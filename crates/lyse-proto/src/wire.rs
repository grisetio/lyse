#![forbid(unsafe_code)]

//! Closed, length-prefixed binary wire protocol for `lysed.sock`, `trustd.sock`,
//! `human.sock`, and Zone 2A/2B vsock channels (INV-RED-1, INV-RED-5, INV-AUTH-1).
//!
//! All encoders and decoders are hand-written without `serde` and forbid `unsafe`.
//! Decoders enforce strict size caps and reject unknown tags, out-of-range enums,
//! invalid tokens, invalid claims, and trailing bytes.

use core::fmt;
use std::io::{self, Read, Write};

use crate::attest::{
    AssumptionCode, BlockCoverage, CheckMode, DataModel, FailFeedback, InconclusiveReason,
    MAX_ASSUMPTIONS, MAX_FAIL_INPUT_BYTES, ObservableKind, TargetArchAbi, TargetTriple, Verdict,
};
use crate::caps::{DegradedReason, TargetFormatIsa};
use crate::claim::{
    ClaimKind, ClaimTier, ClaimValue, ConstClaimValue, DomainParamType, ImplClaimValue,
    InputParamDomain, MAX_BOUNDARY_VALUES, MAX_CONST_BYTES, MAX_IMPL_SOURCE_BYTES,
    MAX_INPUT_PARAMS, MAX_NAME_BYTES, MAX_NOTE_BYTES, MAX_SIG_BYTES, MAX_STUB_ENTRIES,
    MAX_TYPE_BYTES, NoteClaimValue, NoteTag, StubBehavior, StubEntry, StubTarget,
    SubmittableClaimTier,
};
use crate::handle::{Handle, HandleKind, HandleLoc};
use crate::id::{
    BinarySha256, FnContentHash, FnHashAlg, FnId, JobId, JobKind, JobState, Sha256, SliceId,
    SliceSha256,
};
use crate::manifest::{FnRenderKind, RenderEngine};
use crate::token::{DiagCode, Keyword, Layout, Operator, Punct, Radix, Token, safe_token_name};

/// Default hard outer frame cap (16 MiB).
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
pub const MAX_SLICES_PER_BINARY: usize = 32;
pub const MAX_SEGS: usize = 4096;
pub const MAX_FNS: usize = 262_144;
pub const MAX_CALLS: usize = 1_048_576;
pub const MAX_XREFS: usize = 1_048_576;
pub const MAX_STRS: usize = 262_144;
pub const MAX_IMPS: usize = 65_536;
pub const MAX_FN_TOKEN_STREAMS: usize = 65_536;
pub const MAX_TOKENS_PER_STREAM: usize = 65_536;
pub const MAX_DEGRADED_REASONS: usize = 8;

/// Errors produced by the closed binary wire codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    UnexpectedEof,
    TrailingBytes,
    UnknownTag(u8),
    InvalidEnum,
    SizeLimitExceeded,
    InvalidUtf8,
    InvalidToken,
    InvalidClaim,
    InvalidField,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("unexpected EOF in wire frame"),
            Self::TrailingBytes => f.write_str("trailing bytes after wire message"),
            Self::UnknownTag(t) => write!(f, "unknown message or variant tag: {t}"),
            Self::InvalidEnum => f.write_str("out-of-range enum value in wire message"),
            Self::SizeLimitExceeded => f.write_str("wire message or field exceeds size cap"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in structured wire field"),
            Self::InvalidToken => f.write_str("invalid token table index or width"),
            Self::InvalidClaim => f.write_str("claim failed INV-CLM-1 validation on wire"),
            Self::InvalidField => f.write_str("invalid field invariant in wire message"),
        }
    }
}

impl std::error::Error for WireError {}

/// Typed numeric error codes exposed across sockets and stderr (INV-RED-5).
/// Zero free-text error strings are ever transmitted.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    Internal = 1,
    InvalidRequest = 2,
    Unauthorized = 3,
    NotFound = 4,
    Unsupported = 5,
    Conflict = 6,
    ValidationFailed = 7,
    RateLimited = 8,
    SizeLimitExceeded = 9,
    Timeout = 10,
    DaemonUnavailable = 11,
    RollbackDetected = 12,
    SliceMappingConflict = 13,
    NonceInvalid = 14,
    NonceReused = 15,
    SampleHashMismatch = 16,
    WorkerFailed = 17,
    TierUnavailable = 18,
    IntegrityFailure = 19,
}

impl ErrorCode {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::Internal),
            2 => Some(Self::InvalidRequest),
            3 => Some(Self::Unauthorized),
            4 => Some(Self::NotFound),
            5 => Some(Self::Unsupported),
            6 => Some(Self::Conflict),
            7 => Some(Self::ValidationFailed),
            8 => Some(Self::RateLimited),
            9 => Some(Self::SizeLimitExceeded),
            10 => Some(Self::Timeout),
            11 => Some(Self::DaemonUnavailable),
            12 => Some(Self::RollbackDetected),
            13 => Some(Self::SliceMappingConflict),
            14 => Some(Self::NonceInvalid),
            15 => Some(Self::NonceReused),
            16 => Some(Self::SampleHashMismatch),
            17 => Some(Self::WorkerFailed),
            18 => Some(Self::TierUnavailable),
            19 => Some(Self::IntegrityFailure),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Internal => "E_INTERNAL",
            Self::InvalidRequest => "E_INVALID_REQUEST",
            Self::Unauthorized => "E_UNAUTHORIZED",
            Self::NotFound => "E_NOT_FOUND",
            Self::Unsupported => "E_UNSUPPORTED",
            Self::Conflict => "E_CONFLICT",
            Self::ValidationFailed => "E_VALIDATION_FAILED",
            Self::RateLimited => "E_RATE_LIMITED",
            Self::SizeLimitExceeded => "E_SIZE_LIMIT_EXCEEDED",
            Self::Timeout => "E_TIMEOUT",
            Self::DaemonUnavailable => "E_DAEMON_UNAVAILABLE",
            Self::RollbackDetected => "E_ROLLBACK",
            Self::SliceMappingConflict => "E_SLICE_MAPPING_CONFLICT",
            Self::NonceInvalid => "E_NONCE_INVALID",
            Self::NonceReused => "E_NONCE_REUSED",
            Self::SampleHashMismatch => "E_SAMPLE_HASH_MISMATCH",
            Self::WorkerFailed => "E_WORKER_FAILED",
            Self::TierUnavailable => "E_TIER_UNAVAILABLE",
            Self::IntegrityFailure => "E_INTEGRITY_FAILURE",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed error payload: enum code + numeric detail only (INV-RED-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TypedError {
    pub code: ErrorCode,
    pub detail: u64,
}

impl TypedError {
    pub const fn new(code: ErrorCode, detail: u64) -> Self {
        Self { code, detail }
    }
}

impl fmt::Display for TypedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({})", self.code, self.detail)
    }
}

/// Result of a write-time mechanical check in Zone 2A (§4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MechCheckResult {
    pub passed: bool,
    pub reason_code: u16,
    pub checked_items: u32,
}

/// Segment kind enum stored in `facts.db` (`seg` table, §4.2).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SegKind {
    Code = 1,
    RoData = 2,
    Data = 3,
    Bss = 4,
    Other = 5,
}

impl SegKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Code),
            2 => Some(Self::RoData),
            3 => Some(Self::Data),
            4 => Some(Self::Bss),
            5 => Some(Self::Other),
            _ => None,
        }
    }
}

/// Slice table entry returned by Zone 2A `SliceScan` (§3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SliceRecord {
    pub slice_id: SliceId,
    pub offset: u64,
    pub length: u64,
}

/// Segment record produced by T0 (`seg` table, §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegRecord {
    pub va: u64,
    pub size: u64,
    pub file_off: u64,
    pub file_size: u64,
    /// Bitmask: bit 0 = R, bit 1 = W, bit 2 = X.
    pub perms: u8,
    pub kind: SegKind,
    pub slice_offset: u64,
}

/// Function record produced by T1 (`fn` table, §4.2, §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FnRecord {
    pub entry_va: u64,
    pub size: u64,
    pub is_lib: bool,
    /// Allowlisted library symbol index if matched by FLIRT (INV-RED-3).
    pub lib_safe_token: Option<u16>,
    pub fn_content_hash: FnContentHash,
    pub block_count: u32,
}

/// Call edge kind (`call` table).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallKind {
    Direct = 1,
    Indirect = 2,
    Tail = 3,
    Import = 4,
}

impl CallKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Direct),
            2 => Some(Self::Indirect),
            3 => Some(Self::Tail),
            4 => Some(Self::Import),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallRecord {
    pub from_va: u64,
    pub to_va: u64,
    pub kind: CallKind,
}

/// Cross-reference kind (`xref` table).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XrefKind {
    Read = 1,
    Write = 2,
    Addr = 3,
    Call = 4,
    Branch = 5,
}

impl XrefKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Read),
            2 => Some(Self::Write),
            3 => Some(Self::Addr),
            4 => Some(Self::Call),
            5 => Some(Self::Branch),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XrefRecord {
    pub from_va: u64,
    pub to_va: u64,
    pub kind: XrefKind,
}

/// Redacted string record (`str` table, §4.2, INV-DB-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrRecord {
    pub handle: Handle,
    pub va: Option<u64>,
    pub file_off: u64,
    pub len: u32,
}

/// Redacted import record (`imp` table, §4.2, INV-DB-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImpRecord {
    pub handle: Handle,
    pub va: u64,
    pub safe_token: Option<u16>,
}

/// Disassembly or decompilation token stream for one function (§6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnTokenStream {
    pub entry_va: u64,
    pub tokens: Vec<Token>,
}

/// Complete closed T0+T1 analysis output from Zone 2A `w-native`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct T0T1Facts {
    pub format: TargetFormatIsa,
    pub segs: Vec<SegRecord>,
    pub fns: Vec<FnRecord>,
    pub calls: Vec<CallRecord>,
    pub xrefs: Vec<XrefRecord>,
    pub strs: Vec<StrRecord>,
    pub imps: Vec<ImpRecord>,
    pub asm_streams: Vec<FnTokenStream>,
}

/// Typed verdict returned by Zone 2B `w-verify` over its dedicated vsock channel (§5.6, §7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedVerdict {
    /// Echoed 256-bit nonce from `VerifyCheck` (INV-2B-2, INV-ATT-2).
    pub nonce: [u8; 32],
    /// Recomputed `slice_sha256` from Zone 2B sample extraction (§5.6, INV-ID-1).
    pub slice_sha256: SliceSha256,
    /// Recomputed `fn_content_hash` from Zone 2B (INV-2B-7).
    pub fn_content_hash: FnContentHash,
    pub target_arch_abi: TargetArchAbi,
    pub coverage: BlockCoverage,
    pub cases_run: u32,
    pub unsupported_insns: u32,
    pub fp_simd_insns: u32,
    pub unstubbed_calls: u32,
    pub budget_exhausted: bool,
    pub assumptions: Vec<AssumptionCode>,
    pub verdict: Verdict,
    /// Present only when `verdict == Verdict::Fail` (INV-ATT-5).
    pub fail_feedback: Option<FailFeedback>,
}

// ===========================================================================
// Protocol 1: `lysed.sock` (Agent CLI <-> Daemon)
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonRequest {
    /// Sample FD is passed alongside via `SCM_RIGHTS` (§3.6).
    Open { expected_size: u64 },
    ViewMiss {
        slice_sha256: SliceSha256,
        entry_va: u64,
        kind: FnRenderKind,
        wait: bool,
        timeout_secs: u32,
    },
    /// Note: carries NO tier field — agents cannot request `Verified` or `Human` (INV-AUTH-1).
    Claim {
        fn_id: FnId,
        slice_sha256: SliceSha256,
        base_rev: u64,
        idempotency_key: Sha256,
        value: ClaimValue,
        propose_human: bool,
    },
    RetractClaim {
        slice_sha256: SliceSha256,
        claim_id: u64,
    },
    Check {
        claim_id: u64,
        mode: CheckMode,
        wait: bool,
        timeout_secs: u32,
    },
    Run {
        slice_sha256: SliceSha256,
        entry_va: u64,
    },
    JobStatus { job_id: JobId },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonResponse {
    JobAccepted {
        job_id: JobId,
        coalesced: bool,
    },
    JobStatus {
        job_id: JobId,
        kind: JobKind,
        state: JobState,
        result_id: Option<u64>,
        error: Option<TypedError>,
    },
    Unsupported {
        reasons: Vec<DegradedReason>,
    },
    Error(TypedError),
}

// ===========================================================================
// Protocol 2: `trustd.sock` (Zone 1B `lysed` <-> Zone 1A `lyse-trustd`)
// ===========================================================================

/// Payload of `TrustRequest::SubmitClaim` (boxed to keep `TrustRequest` compact).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitClaimRequest {
    pub fn_id: FnId,
    pub slice_sha256: SliceSha256,
    pub base_rev: u64,
    pub idempotency_key: Sha256,
    pub value: ClaimValue,
    /// Optional function content hash observed in `facts.db` at claim submission (INV-2B-7, S17).
    pub claimed_fn_hash: Option<FnContentHash>,
    /// INV-AUTH-1: `Guess | Evidenced` ONLY.
    pub tier: SubmittableClaimTier,
    pub mech_check: Option<MechCheckResult>,
    pub propose_human: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustRequest {
    /// INV-AUTH-1: `tier` is [`SubmittableClaimTier`] (`Guess | Evidenced` ONLY).
    SubmitClaim(Box<SubmitClaimRequest>),
    RetractClaim {
        claim_id: u64,
    },
    /// §5.6: `lysed` forwards ONLY `claim_id` and `mode`.
    RequestCheck {
        claim_id: u64,
        mode: CheckMode,
    },
    GetCheckpoint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustResponse {
    ClaimCommitted {
        claim_id: u64,
        rev: u64,
        claims_seq: u64,
        effective_tier: ClaimTier,
        deduplicated: bool,
    },
    ClaimRetracted {
        claim_id: u64,
        claims_seq: u64,
    },
    CheckCompleted {
        attestation_id: u64,
        claims_seq: u64,
        verdict: Verdict,
        fail_feedback: Option<FailFeedback>,
    },
    Checkpoint {
        claims_seq: u64,
        head_hash: Sha256,
        signature: [u8; 64],
    },
    Error(TypedError),
}

// ===========================================================================
// Protocol 3: `human.sock` (Operator `lyse-trust` <-> Zone 1A `lyse-trustd`)
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HumanRequest {
    ConfirmProposal {
        proposal_id: u64,
        signature: Option<[u8; 64]>,
    },
    EnrollHuman {
        public_key: [u8; 32],
        key_id: [u8; 16],
    },
    RetractAny {
        claim_id: u64,
        signature: Option<[u8; 64]>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HumanResponse {
    ProposalConfirmed {
        claim_id: u64,
        rev: u64,
        claims_seq: u64,
    },
    HumanEnrolled {
        key_id: [u8; 16],
    },
    ClaimRetracted {
        claim_id: u64,
        claims_seq: u64,
    },
    Error(TypedError),
}

// ===========================================================================
// Protocol 4: vsock Worker Protocol (Zone 1B/1A <-> Zone 2A / Zone 2B)
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerRequest {
    SliceScan {
        binary_sha256: BinarySha256,
        file_size: u64,
    },
    AnalyzeT0T1 {
        slice_sha256: SliceSha256,
        slice_id: SliceId,
        slice_offset: u64,
        slice_len: u64,
    },
    DecompileT2 {
        slice_sha256: SliceSha256,
        entry_va: u64,
    },
    DecompileT3 {
        slice_sha256: SliceSha256,
        entry_va: u64,
    },
    MechCheck {
        slice_sha256: SliceSha256,
        entry_va: u64,
        claim_kind: ClaimKind,
        value: ClaimValue,
    },
    /// Zone 2B `w-verify` request (§5.6).
    VerifyCheck {
        nonce: [u8; 32],
        seed: [u8; 32],
        fn_id: FnId,
        expected_fn_hash: FnContentHash,
        mode: CheckMode,
        claim_value: ClaimValue,
        min_block_coverage_bps: u32,
        max_cases: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerResponse {
    SliceTable {
        format: TargetFormatIsa,
        slices: Vec<SliceRecord>,
    },
    T0T1Result(Box<T0T1Facts>),
    DecompileResult {
        entry_va: u64,
        engine: RenderEngine,
        tokens: Vec<Token>,
    },
    MechCheckResult(MechCheckResult),
    TypedVerdict(TypedVerdict),
    Error(TypedError),
}

// ===========================================================================
// WireCodec trait and length-prefixed framing helpers
// ===========================================================================

/// Trait implemented by closed wire message types.
pub trait WireCodec: Sized {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError>;
    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError>;

    /// Encode as `<u32_le payload_len><payload_bytes>`.
    fn encode_frame(&self) -> Result<Vec<u8>, WireError> {
        let mut enc = Encoder::new();
        enc.put_u32(0); // placeholder for length
        self.encode_body(&mut enc)?;
        let payload_len = enc.buf.len() - 4;
        if payload_len > MAX_FRAME_LEN {
            return Err(WireError::SizeLimitExceeded);
        }
        enc.buf[..4].copy_from_slice(&(payload_len as u32).to_le_bytes());
        Ok(enc.buf)
    }

    /// Decode from `<u32_le payload_len><payload_bytes>`, enforcing `max_len` and no trailing bytes.
    fn decode_frame(frame: &[u8], max_len: usize) -> Result<Self, WireError> {
        if frame.len() < 4 {
            return Err(WireError::UnexpectedEof);
        }
        let len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
        if len > max_len || len > MAX_FRAME_LEN {
            return Err(WireError::SizeLimitExceeded);
        }
        let payload = &frame[4..];
        if payload.len() < len {
            return Err(WireError::UnexpectedEof);
        }
        if payload.len() > len {
            return Err(WireError::TrailingBytes);
        }
        let mut dec = Decoder::new(payload);
        let msg = Self::decode_body(&mut dec)?;
        dec.finish()?;
        Ok(msg)
    }
}

/// Write a length-prefixed wire message to any `Write` stream.
pub fn write_frame<W: Write, T: WireCodec>(w: &mut W, msg: &T) -> io::Result<()> {
    let bytes = msg
        .encode_frame()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    w.write_all(&bytes)?;
    w.flush()
}

/// Read a length-prefixed wire message from any `Read` stream with an explicit byte cap.
pub fn read_frame<R: Read, T: WireCodec>(r: &mut R, max_len: usize) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > max_len || len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            WireError::SizeLimitExceeded,
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    let mut dec = Decoder::new(&payload);
    let msg = T::decode_body(&mut dec)
        .and_then(|m| {
            dec.finish()?;
            Ok(m)
        })
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(msg)
}

// ===========================================================================
// Hand-written Encoder & Decoder (`#![forbid(unsafe_code)]`)
// ===========================================================================

pub struct Encoder {
    buf: Vec<u8>,
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Encoder {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    fn put_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn put_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    fn put_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn put_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn put_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn put_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn put_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn put_bytes(&mut self, bytes: &[u8], cap: usize) -> Result<(), WireError> {
        if bytes.len() > cap {
            return Err(WireError::SizeLimitExceeded);
        }
        let len = u32::try_from(bytes.len()).map_err(|_| WireError::SizeLimitExceeded)?;
        self.put_u32(len);
        self.put_raw(bytes);
        Ok(())
    }

    fn put_str(&mut self, s: &str, cap: usize) -> Result<(), WireError> {
        self.put_bytes(s.as_bytes(), cap)
    }

    fn put_slice_id(&mut self, id: SliceId) {
        match id {
            SliceId::Thin => self.put_u8(1),
            SliceId::MachO {
                cputype,
                cpusubtype,
            } => {
                self.put_u8(2);
                self.put_u32(cputype);
                self.put_u32(cpusubtype);
            }
        }
    }

    fn put_fn_id(&mut self, id: &FnId) {
        self.put_raw(id.binary_sha256.as_bytes());
        self.put_slice_id(id.slice_id);
        self.put_u64(id.entry_va);
    }

    fn put_fn_content_hash(&mut self, h: &FnContentHash) {
        self.put_u8(h.alg as u8);
        self.put_raw(h.hash.as_bytes());
    }

    fn write_opt_fn_hash(&mut self, opt: Option<&FnContentHash>) {
        match opt {
            Some(h) => {
                self.put_u8(1);
                self.put_fn_content_hash(h);
            }
            None => self.put_u8(0),
        }
    }

    fn put_handle(&mut self, h: Handle) {
        self.put_u8(h.kind.as_u8());
        match h.loc {
            HandleLoc::Va(v) => {
                self.put_u8(1);
                self.put_u64(v);
            }
            HandleLoc::FileOff(v) => {
                self.put_u8(2);
                self.put_u64(v);
            }
            HandleLoc::ConstPool(v) => {
                self.put_u8(3);
                self.put_u32(v);
            }
            HandleLoc::UserStr(v) => {
                self.put_u8(4);
                self.put_u32(v);
            }
            HandleLoc::RoData(v) => {
                self.put_u8(5);
                self.put_u64(v);
            }
        }
        self.put_raw(&h.hash6);
    }

    fn put_token(&mut self, tok: Token) -> Result<(), WireError> {
        tok.validate().map_err(|_| WireError::InvalidToken)?;
        match tok {
            Token::Keyword(k) => {
                self.put_u8(1);
                self.put_u16(k.as_u16());
            }
            Token::Operator(op) => {
                self.put_u8(2);
                self.put_u16(op.as_u16());
            }
            Token::Punct(p) => {
                self.put_u8(3);
                self.put_u8(p.as_u8());
            }
            Token::Layout(l) => {
                self.put_u8(4);
                self.put_u8(l.as_u8());
            }
            Token::Mnemonic(idx) => {
                self.put_u8(5);
                self.put_u16(idx);
            }
            Token::Register(idx) => {
                self.put_u8(6);
                self.put_u16(idx);
            }
            Token::Number {
                value,
                width,
                radix,
            } => {
                self.put_u8(7);
                self.put_u64(value);
                self.put_u8(width);
                self.put_u8(radix.as_u8());
            }
            Token::Local(slot) => {
                self.put_u8(8);
                self.put_u32(slot);
            }
            Token::Label(ord) => {
                self.put_u8(9);
                self.put_u32(ord);
            }
            Token::FnRef(va) => {
                self.put_u8(10);
                self.put_u64(va);
            }
            Token::DataRef(va) => {
                self.put_u8(11);
                self.put_u64(va);
            }
            Token::TypeRef { type_id, offset } => {
                self.put_u8(12);
                self.put_u32(type_id);
                self.put_u32(offset);
            }
            Token::FieldRef { type_id, offset } => {
                self.put_u8(13);
                self.put_u32(type_id);
                self.put_u32(offset);
            }
            Token::StrRef(h) => {
                self.put_u8(14);
                self.put_handle(h);
            }
            Token::SymRef(h) => {
                self.put_u8(15);
                self.put_handle(h);
            }
            Token::SafeToken(idx) => {
                self.put_u8(16);
                self.put_u16(idx);
            }
            Token::Diag(code) => {
                self.put_u8(17);
                self.put_u16(code.as_u16());
            }
        }
        Ok(())
    }

    fn put_tokens(&mut self, tokens: &[Token]) -> Result<(), WireError> {
        if tokens.len() > MAX_TOKENS_PER_STREAM {
            return Err(WireError::SizeLimitExceeded);
        }
        self.put_u32(tokens.len() as u32);
        for &t in tokens {
            self.put_token(t)?;
        }
        Ok(())
    }

    fn put_claim_value(&mut self, val: &ClaimValue) -> Result<(), WireError> {
        val.validate().map_err(|_| WireError::InvalidClaim)?;
        self.put_u8(val.kind().as_u8());
        match val {
            ClaimValue::Name(s) => self.put_str(s, MAX_NAME_BYTES)?,
            ClaimValue::Sig(s) => self.put_str(s, MAX_SIG_BYTES)?,
            ClaimValue::Type(s) => self.put_str(s, MAX_TYPE_BYTES)?,
            ClaimValue::Const(c) => {
                self.put_u64(c.va);
                self.put_u32(c.len);
                self.put_bytes(&c.bytes, MAX_CONST_BYTES)?;
            }
            ClaimValue::Impl(imp) => {
                self.put_str(&imp.source, MAX_IMPL_SOURCE_BYTES)?;
                if imp.stub_spec.len() > MAX_STUB_ENTRIES {
                    return Err(WireError::SizeLimitExceeded);
                }
                self.put_u32(imp.stub_spec.len() as u32);
                for s in &imp.stub_spec {
                    match s.target {
                        StubTarget::TargetVa(va) => {
                            self.put_u8(1);
                            self.put_u64(va);
                        }
                        StubTarget::SafeToken(idx) => {
                            self.put_u8(2);
                            self.put_u16(idx);
                        }
                    }
                    self.put_str(&s.candidate_name, MAX_NAME_BYTES)?;
                    self.put_u8(s.arity);
                    match s.behavior {
                        StubBehavior::ReturnConst(v) => {
                            self.put_u8(1);
                            self.put_u64(v);
                        }
                        StubBehavior::ReturnArg(i) => {
                            self.put_u8(2);
                            self.put_u8(i);
                        }
                        StubBehavior::PureHash => self.put_u8(3),
                        StubBehavior::Trap => self.put_u8(4),
                    }
                }
                if imp.input_domain.len() > MAX_INPUT_PARAMS {
                    return Err(WireError::SizeLimitExceeded);
                }
                self.put_u32(imp.input_domain.len() as u32);
                for p in &imp.input_domain {
                    self.put_u8(p.param_index);
                    self.put_u8(p.param_type.as_u8());
                    self.put_i64(p.min_val);
                    self.put_i64(p.max_val);
                    self.put_bool(p.allow_null);
                    if p.boundary_values.len() > MAX_BOUNDARY_VALUES {
                        return Err(WireError::SizeLimitExceeded);
                    }
                    self.put_u32(p.boundary_values.len() as u32);
                    for &bv in &p.boundary_values {
                        self.put_i64(bv);
                    }
                }
            }
            ClaimValue::Note(n) => {
                self.put_u8(n.tag.as_u8());
                self.put_str(&n.text, MAX_NOTE_BYTES)?;
            }
        }
        Ok(())
    }

    fn put_typed_error(&mut self, err: TypedError) {
        self.put_u16(err.code.as_u16());
        self.put_u64(err.detail);
    }

    fn put_mech_check_result(&mut self, m: MechCheckResult) {
        self.put_bool(m.passed);
        self.put_u16(m.reason_code);
        self.put_u32(m.checked_items);
    }

    fn put_verdict(&mut self, v: Verdict) {
        match v {
            Verdict::Pass => self.put_u8(1),
            Verdict::Fail => self.put_u8(2),
            Verdict::Inconclusive(reason) => {
                self.put_u8(3);
                self.put_u8(reason.as_u8());
            }
            Verdict::Unsupported => self.put_u8(4),
        }
    }

    fn put_fail_feedback(&mut self, fb: &FailFeedback) -> Result<(), WireError> {
        fb.validate().map_err(|_| WireError::SizeLimitExceeded)?;
        self.put_bytes(&fb.diverging_input, MAX_FAIL_INPUT_BYTES)?;
        self.put_u8(fb.observable.as_u8());
        self.put_u64(fb.target_pc);
        Ok(())
    }
}

pub struct Decoder<'a> {
    buf: &'a [u8],
}

impl<'a> Decoder<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub fn finish(self) -> Result<(), WireError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(WireError::TrailingBytes)
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.buf.len() < n {
            return Err(WireError::UnexpectedEof);
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    fn bool(&mut self) -> Result<bool, WireError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WireError::InvalidEnum),
        }
    }

    fn u16(&mut self) -> Result<u16, WireError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, WireError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, WireError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn i64(&mut self) -> Result<i64, WireError> {
        let b = self.take(8)?;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let b = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn bytes(&mut self, cap: usize) -> Result<Vec<u8>, WireError> {
        let len = self.u32()? as usize;
        if len > cap {
            return Err(WireError::SizeLimitExceeded);
        }
        Ok(self.take(len)?.to_vec())
    }

    fn string(&mut self, cap: usize) -> Result<String, WireError> {
        let b = self.bytes(cap)?;
        String::from_utf8(b).map_err(|_| WireError::InvalidUtf8)
    }

    fn slice_id(&mut self) -> Result<SliceId, WireError> {
        match self.u8()? {
            1 => Ok(SliceId::Thin),
            2 => Ok(SliceId::MachO {
                cputype: self.u32()?,
                cpusubtype: self.u32()?,
            }),
            t => Err(WireError::UnknownTag(t)),
        }
    }

    fn fn_id(&mut self) -> Result<FnId, WireError> {
        Ok(FnId {
            binary_sha256: BinarySha256::from_bytes(self.fixed::<32>()?),
            slice_id: self.slice_id()?,
            entry_va: self.u64()?,
        })
    }

    fn fn_content_hash(&mut self) -> Result<FnContentHash, WireError> {
        let alg = FnHashAlg::from_u8(self.u8()?).ok_or(WireError::InvalidEnum)?;
        let hash = Sha256::from_bytes(self.fixed::<32>()?);
        Ok(FnContentHash { alg, hash })
    }

    fn read_opt_fn_hash(&mut self) -> Result<Option<FnContentHash>, WireError> {
        if self.bool()? {
            Ok(Some(self.fn_content_hash()?))
        } else {
            Ok(None)
        }
    }

    fn handle(&mut self) -> Result<Handle, WireError> {
        let kind = HandleKind::from_u8(self.u8()?).ok_or(WireError::InvalidEnum)?;
        let loc = match self.u8()? {
            1 => HandleLoc::Va(self.u64()?),
            2 => HandleLoc::FileOff(self.u64()?),
            3 => HandleLoc::ConstPool(self.u32()?),
            4 => HandleLoc::UserStr(self.u32()?),
            5 => HandleLoc::RoData(self.u64()?),
            t => return Err(WireError::UnknownTag(t)),
        };
        let hash6 = self.fixed::<6>()?;
        Ok(Handle { kind, loc, hash6 })
    }

    fn token(&mut self) -> Result<Token, WireError> {
        let tok = match self.u8()? {
            1 => Token::Keyword(Keyword::from_u16(self.u16()?).ok_or(WireError::InvalidEnum)?),
            2 => Token::Operator(Operator::from_u16(self.u16()?).ok_or(WireError::InvalidEnum)?),
            3 => Token::Punct(Punct::from_u8(self.u8()?).ok_or(WireError::InvalidEnum)?),
            4 => Token::Layout(Layout::from_u8(self.u8()?).ok_or(WireError::InvalidEnum)?),
            5 => Token::Mnemonic(self.u16()?),
            6 => Token::Register(self.u16()?),
            7 => Token::Number {
                value: self.u64()?,
                width: self.u8()?,
                radix: Radix::from_u8(self.u8()?).ok_or(WireError::InvalidEnum)?,
            },
            8 => Token::Local(self.u32()?),
            9 => Token::Label(self.u32()?),
            10 => Token::FnRef(self.u64()?),
            11 => Token::DataRef(self.u64()?),
            12 => Token::TypeRef {
                type_id: self.u32()?,
                offset: self.u32()?,
            },
            13 => Token::FieldRef {
                type_id: self.u32()?,
                offset: self.u32()?,
            },
            14 => Token::StrRef(self.handle()?),
            15 => Token::SymRef(self.handle()?),
            16 => Token::SafeToken(self.u16()?),
            17 => Token::Diag(DiagCode::from_u16(self.u16()?).ok_or(WireError::InvalidEnum)?),
            t => return Err(WireError::UnknownTag(t)),
        };
        tok.validate().map_err(|_| WireError::InvalidToken)?;
        Ok(tok)
    }

    fn tokens(&mut self) -> Result<Vec<Token>, WireError> {
        let count = self.u32()? as usize;
        if count > MAX_TOKENS_PER_STREAM {
            return Err(WireError::SizeLimitExceeded);
        }
        let mut out = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            out.push(self.token()?);
        }
        Ok(out)
    }

    fn claim_value(&mut self) -> Result<ClaimValue, WireError> {
        let kind = ClaimKind::from_u8(self.u8()?).ok_or(WireError::InvalidEnum)?;
        let val = match kind {
            ClaimKind::Name => ClaimValue::Name(self.string(MAX_NAME_BYTES)?),
            ClaimKind::Sig => ClaimValue::Sig(self.string(MAX_SIG_BYTES)?),
            ClaimKind::Type => ClaimValue::Type(self.string(MAX_TYPE_BYTES)?),
            ClaimKind::Const => {
                let va = self.u64()?;
                let len = self.u32()?;
                let bytes = self.bytes(MAX_CONST_BYTES)?;
                ClaimValue::Const(ConstClaimValue { va, len, bytes })
            }
            ClaimKind::Impl => {
                let source = self.string(MAX_IMPL_SOURCE_BYTES)?;
                let stub_count = self.u32()? as usize;
                if stub_count > MAX_STUB_ENTRIES {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut stub_spec = Vec::with_capacity(stub_count);
                for _ in 0..stub_count {
                    let target = match self.u8()? {
                        1 => StubTarget::TargetVa(self.u64()?),
                        2 => StubTarget::SafeToken(self.u16()?),
                        t => return Err(WireError::UnknownTag(t)),
                    };
                    let candidate_name = self.string(MAX_NAME_BYTES)?;
                    let arity = self.u8()?;
                    let behavior = match self.u8()? {
                        1 => StubBehavior::ReturnConst(self.u64()?),
                        2 => StubBehavior::ReturnArg(self.u8()?),
                        3 => StubBehavior::PureHash,
                        4 => StubBehavior::Trap,
                        t => return Err(WireError::UnknownTag(t)),
                    };
                    stub_spec.push(StubEntry {
                        target,
                        candidate_name,
                        arity,
                        behavior,
                    });
                }
                let param_count = self.u32()? as usize;
                if param_count > MAX_INPUT_PARAMS {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut input_domain = Vec::with_capacity(param_count);
                for _ in 0..param_count {
                    let param_index = self.u8()?;
                    let param_type =
                        DomainParamType::from_u8(self.u8()?).ok_or(WireError::InvalidEnum)?;
                    let min_val = self.i64()?;
                    let max_val = self.i64()?;
                    let allow_null = self.bool()?;
                    let bcount = self.u32()? as usize;
                    if bcount > MAX_BOUNDARY_VALUES {
                        return Err(WireError::SizeLimitExceeded);
                    }
                    let mut boundary_values = Vec::with_capacity(bcount);
                    for _ in 0..bcount {
                        boundary_values.push(self.i64()?);
                    }
                    input_domain.push(InputParamDomain {
                        param_index,
                        param_type,
                        min_val,
                        max_val,
                        allow_null,
                        boundary_values,
                    });
                }
                ClaimValue::Impl(ImplClaimValue {
                    source,
                    stub_spec,
                    input_domain,
                })
            }
            ClaimKind::Note => {
                let tag = NoteTag::from_u8(self.u8()?).ok_or(WireError::InvalidEnum)?;
                let text = self.string(MAX_NOTE_BYTES)?;
                ClaimValue::Note(NoteClaimValue { tag, text })
            }
        };
        val.validate().map_err(|_| WireError::InvalidClaim)?;
        Ok(val)
    }

    fn typed_error(&mut self) -> Result<TypedError, WireError> {
        let code = ErrorCode::from_u16(self.u16()?).ok_or(WireError::InvalidEnum)?;
        let detail = self.u64()?;
        Ok(TypedError { code, detail })
    }

    fn mech_check_result(&mut self) -> Result<MechCheckResult, WireError> {
        Ok(MechCheckResult {
            passed: self.bool()?,
            reason_code: self.u16()?,
            checked_items: self.u32()?,
        })
    }

    fn verdict(&mut self) -> Result<Verdict, WireError> {
        match self.u8()? {
            1 => Ok(Verdict::Pass),
            2 => Ok(Verdict::Fail),
            3 => Ok(Verdict::Inconclusive(
                InconclusiveReason::from_u8(self.u8()?).ok_or(WireError::InvalidEnum)?,
            )),
            4 => Ok(Verdict::Unsupported),
            t => Err(WireError::UnknownTag(t)),
        }
    }

    fn fail_feedback(&mut self) -> Result<FailFeedback, WireError> {
        let diverging_input = self.bytes(MAX_FAIL_INPUT_BYTES)?;
        let observable = ObservableKind::from_u8(self.u8()?).ok_or(WireError::InvalidEnum)?;
        let target_pc = self.u64()?;
        let fb = FailFeedback {
            diverging_input,
            observable,
            target_pc,
        };
        fb.validate().map_err(|_| WireError::InvalidField)?;
        Ok(fb)
    }
}

// ===========================================================================
// WireCodec implementations
// ===========================================================================

impl WireCodec for DaemonRequest {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        match self {
            Self::Open { expected_size } => {
                enc.put_u8(1);
                enc.put_u64(*expected_size);
            }
            Self::ViewMiss {
                slice_sha256,
                entry_va,
                kind,
                wait,
                timeout_secs,
            } => {
                enc.put_u8(2);
                enc.put_raw(slice_sha256.as_bytes());
                enc.put_u64(*entry_va);
                enc.put_u8(kind.as_u8());
                enc.put_bool(*wait);
                enc.put_u32(*timeout_secs);
            }
            Self::Claim {
                fn_id,
                slice_sha256,
                base_rev,
                idempotency_key,
                value,
                propose_human,
            } => {
                enc.put_u8(3);
                enc.put_fn_id(fn_id);
                enc.put_raw(slice_sha256.as_bytes());
                enc.put_u64(*base_rev);
                enc.put_raw(idempotency_key.as_bytes());
                enc.put_claim_value(value)?;
                enc.put_bool(*propose_human);
            }
            Self::RetractClaim {
                slice_sha256,
                claim_id,
            } => {
                enc.put_u8(4);
                enc.put_raw(slice_sha256.as_bytes());
                enc.put_u64(*claim_id);
            }
            Self::Check {
                claim_id,
                mode,
                wait,
                timeout_secs,
            } => {
                enc.put_u8(5);
                enc.put_u64(*claim_id);
                enc.put_u8(mode.as_u8());
                enc.put_bool(*wait);
                enc.put_u32(*timeout_secs);
            }
            Self::Run {
                slice_sha256,
                entry_va,
            } => {
                enc.put_u8(6);
                enc.put_raw(slice_sha256.as_bytes());
                enc.put_u64(*entry_va);
            }
            Self::JobStatus { job_id } => {
                enc.put_u8(7);
                enc.put_raw(&job_id.to_bytes());
            }
        }
        Ok(())
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.u8()? {
            1 => Ok(Self::Open {
                expected_size: dec.u64()?,
            }),
            2 => Ok(Self::ViewMiss {
                slice_sha256: SliceSha256::from_bytes(dec.fixed::<32>()?),
                entry_va: dec.u64()?,
                kind: FnRenderKind::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?,
                wait: dec.bool()?,
                timeout_secs: dec.u32()?,
            }),
            3 => Ok(Self::Claim {
                fn_id: dec.fn_id()?,
                slice_sha256: SliceSha256::from_bytes(dec.fixed::<32>()?),
                base_rev: dec.u64()?,
                idempotency_key: Sha256::from_bytes(dec.fixed::<32>()?),
                value: dec.claim_value()?,
                propose_human: dec.bool()?,
            }),
            4 => Ok(Self::RetractClaim {
                slice_sha256: SliceSha256::from_bytes(dec.fixed::<32>()?),
                claim_id: dec.u64()?,
            }),
            5 => Ok(Self::Check {
                claim_id: dec.u64()?,
                mode: CheckMode::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?,
                wait: dec.bool()?,
                timeout_secs: dec.u32()?,
            }),
            6 => Ok(Self::Run {
                slice_sha256: SliceSha256::from_bytes(dec.fixed::<32>()?),
                entry_va: dec.u64()?,
            }),
            7 => Ok(Self::JobStatus {
                job_id: JobId::from_bytes(dec.fixed::<16>()?),
            }),
            t => Err(WireError::UnknownTag(t)),
        }
    }
}

impl WireCodec for DaemonResponse {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        match self {
            Self::JobAccepted { job_id, coalesced } => {
                enc.put_u8(1);
                enc.put_raw(&job_id.to_bytes());
                enc.put_bool(*coalesced);
            }
            Self::JobStatus {
                job_id,
                kind,
                state,
                result_id,
                error,
            } => {
                enc.put_u8(2);
                enc.put_raw(&job_id.to_bytes());
                enc.put_u8(kind.as_u8());
                enc.put_u8(state.as_u8());
                match result_id {
                    Some(id) => {
                        enc.put_u8(1);
                        enc.put_u64(*id);
                    }
                    None => enc.put_u8(0),
                }
                match error {
                    Some(err) => {
                        enc.put_u8(1);
                        enc.put_typed_error(*err);
                    }
                    None => enc.put_u8(0),
                }
            }
            Self::Unsupported { reasons } => {
                enc.put_u8(3);
                if reasons.len() > MAX_DEGRADED_REASONS {
                    return Err(WireError::SizeLimitExceeded);
                }
                enc.put_u32(reasons.len() as u32);
                for &r in reasons {
                    enc.put_u8(r.as_u8());
                }
            }
            Self::Error(err) => {
                enc.put_u8(4);
                enc.put_typed_error(*err);
            }
        }
        Ok(())
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.u8()? {
            1 => Ok(Self::JobAccepted {
                job_id: JobId::from_bytes(dec.fixed::<16>()?),
                coalesced: dec.bool()?,
            }),
            2 => {
                let job_id = JobId::from_bytes(dec.fixed::<16>()?);
                let kind = JobKind::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
                let state = JobState::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
                let result_id = if dec.bool()? { Some(dec.u64()?) } else { None };
                let error = if dec.bool()? {
                    Some(dec.typed_error()?)
                } else {
                    None
                };
                Ok(Self::JobStatus {
                    job_id,
                    kind,
                    state,
                    result_id,
                    error,
                })
            }
            3 => {
                let count = dec.u32()? as usize;
                if count > MAX_DEGRADED_REASONS {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut reasons = Vec::with_capacity(count);
                for _ in 0..count {
                    reasons.push(
                        DegradedReason::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?,
                    );
                }
                Ok(Self::Unsupported { reasons })
            }
            4 => Ok(Self::Error(dec.typed_error()?)),
            t => Err(WireError::UnknownTag(t)),
        }
    }
}

impl WireCodec for TrustRequest {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        match self {
            Self::SubmitClaim(req) => {
                enc.put_u8(1);
                enc.put_fn_id(&req.fn_id);
                enc.put_raw(req.slice_sha256.as_bytes());
                enc.put_u64(req.base_rev);
                enc.put_raw(req.idempotency_key.as_bytes());
                enc.put_claim_value(&req.value)?;
                enc.write_opt_fn_hash(req.claimed_fn_hash.as_ref());
                enc.put_u8(req.tier.as_u8());
                match req.mech_check {
                    Some(m) => {
                        enc.put_u8(1);
                        enc.put_mech_check_result(m);
                    }
                    None => enc.put_u8(0),
                }
                enc.put_bool(req.propose_human);
            }
            Self::RetractClaim { claim_id } => {
                enc.put_u8(2);
                enc.put_u64(*claim_id);
            }
            Self::RequestCheck { claim_id, mode } => {
                enc.put_u8(3);
                enc.put_u64(*claim_id);
                enc.put_u8(mode.as_u8());
            }
            Self::GetCheckpoint => {
                enc.put_u8(4);
            }
        }
        Ok(())
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.u8()? {
            1 => {
                let fn_id = dec.fn_id()?;
                let slice_sha256 = SliceSha256::from_bytes(dec.fixed::<32>()?);
                let base_rev = dec.u64()?;
                let idempotency_key = Sha256::from_bytes(dec.fixed::<32>()?);
                let value = dec.claim_value()?;
                let claimed_fn_hash = dec.read_opt_fn_hash()?;
                // INV-AUTH-1: rejects raw bytes 3 (Verified) or 4 (Human)!
                let tier =
                    SubmittableClaimTier::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
                let mech_check = if dec.bool()? {
                    Some(dec.mech_check_result()?)
                } else {
                    None
                };
                let propose_human = dec.bool()?;
                Ok(Self::SubmitClaim(Box::new(SubmitClaimRequest {
                    fn_id,
                    slice_sha256,
                    base_rev,
                    idempotency_key,
                    value,
                    claimed_fn_hash,
                    tier,
                    mech_check,
                    propose_human,
                })))
            }
            2 => Ok(Self::RetractClaim {
                claim_id: dec.u64()?,
            }),
            3 => Ok(Self::RequestCheck {
                claim_id: dec.u64()?,
                mode: CheckMode::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?,
            }),
            4 => Ok(Self::GetCheckpoint),
            t => Err(WireError::UnknownTag(t)),
        }
    }
}

impl WireCodec for TrustResponse {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        match self {
            Self::ClaimCommitted {
                claim_id,
                rev,
                claims_seq,
                effective_tier,
                deduplicated,
            } => {
                enc.put_u8(1);
                enc.put_u64(*claim_id);
                enc.put_u64(*rev);
                enc.put_u64(*claims_seq);
                enc.put_u8(effective_tier.as_u8());
                enc.put_bool(*deduplicated);
            }
            Self::ClaimRetracted {
                claim_id,
                claims_seq,
            } => {
                enc.put_u8(2);
                enc.put_u64(*claim_id);
                enc.put_u64(*claims_seq);
            }
            Self::CheckCompleted {
                attestation_id,
                claims_seq,
                verdict,
                fail_feedback,
            } => {
                enc.put_u8(3);
                enc.put_u64(*attestation_id);
                enc.put_u64(*claims_seq);
                enc.put_verdict(*verdict);
                match fail_feedback {
                    Some(fb) => {
                        if *verdict != Verdict::Fail {
                            return Err(WireError::InvalidField);
                        }
                        enc.put_u8(1);
                        enc.put_fail_feedback(fb)?;
                    }
                    None => enc.put_u8(0),
                }
            }
            Self::Checkpoint {
                claims_seq,
                head_hash,
                signature,
            } => {
                enc.put_u8(4);
                enc.put_u64(*claims_seq);
                enc.put_raw(head_hash.as_bytes());
                enc.put_raw(signature);
            }
            Self::Error(err) => {
                enc.put_u8(5);
                enc.put_typed_error(*err);
            }
        }
        Ok(())
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.u8()? {
            1 => Ok(Self::ClaimCommitted {
                claim_id: dec.u64()?,
                rev: dec.u64()?,
                claims_seq: dec.u64()?,
                effective_tier: ClaimTier::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?,
                deduplicated: dec.bool()?,
            }),
            2 => Ok(Self::ClaimRetracted {
                claim_id: dec.u64()?,
                claims_seq: dec.u64()?,
            }),
            3 => {
                let attestation_id = dec.u64()?;
                let claims_seq = dec.u64()?;
                let verdict = dec.verdict()?;
                let fail_feedback = if dec.bool()? {
                    if verdict != Verdict::Fail {
                        return Err(WireError::InvalidField);
                    }
                    Some(dec.fail_feedback()?)
                } else {
                    None
                };
                Ok(Self::CheckCompleted {
                    attestation_id,
                    claims_seq,
                    verdict,
                    fail_feedback,
                })
            }
            4 => Ok(Self::Checkpoint {
                claims_seq: dec.u64()?,
                head_hash: Sha256::from_bytes(dec.fixed::<32>()?),
                signature: dec.fixed::<64>()?,
            }),
            5 => Ok(Self::Error(dec.typed_error()?)),
            t => Err(WireError::UnknownTag(t)),
        }
    }
}

impl WireCodec for HumanRequest {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        match self {
            Self::ConfirmProposal {
                proposal_id,
                signature,
            } => {
                enc.put_u8(1);
                enc.put_u64(*proposal_id);
                match signature {
                    Some(sig) => {
                        enc.put_u8(1);
                        enc.put_raw(sig);
                    }
                    None => enc.put_u8(0),
                }
            }
            Self::EnrollHuman { public_key, key_id } => {
                enc.put_u8(2);
                enc.put_raw(public_key);
                enc.put_raw(key_id);
            }
            Self::RetractAny {
                claim_id,
                signature,
            } => {
                enc.put_u8(3);
                enc.put_u64(*claim_id);
                match signature {
                    Some(sig) => {
                        enc.put_u8(1);
                        enc.put_raw(sig);
                    }
                    None => enc.put_u8(0),
                }
            }
        }
        Ok(())
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.u8()? {
            1 => Ok(Self::ConfirmProposal {
                proposal_id: dec.u64()?,
                signature: if dec.bool()? {
                    Some(dec.fixed::<64>()?)
                } else {
                    None
                },
            }),
            2 => Ok(Self::EnrollHuman {
                public_key: dec.fixed::<32>()?,
                key_id: dec.fixed::<16>()?,
            }),
            3 => Ok(Self::RetractAny {
                claim_id: dec.u64()?,
                signature: if dec.bool()? {
                    Some(dec.fixed::<64>()?)
                } else {
                    None
                },
            }),
            t => Err(WireError::UnknownTag(t)),
        }
    }
}

impl WireCodec for HumanResponse {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        match self {
            Self::ProposalConfirmed {
                claim_id,
                rev,
                claims_seq,
            } => {
                enc.put_u8(1);
                enc.put_u64(*claim_id);
                enc.put_u64(*rev);
                enc.put_u64(*claims_seq);
            }
            Self::HumanEnrolled { key_id } => {
                enc.put_u8(2);
                enc.put_raw(key_id);
            }
            Self::ClaimRetracted {
                claim_id,
                claims_seq,
            } => {
                enc.put_u8(3);
                enc.put_u64(*claim_id);
                enc.put_u64(*claims_seq);
            }
            Self::Error(err) => {
                enc.put_u8(4);
                enc.put_typed_error(*err);
            }
        }
        Ok(())
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.u8()? {
            1 => Ok(Self::ProposalConfirmed {
                claim_id: dec.u64()?,
                rev: dec.u64()?,
                claims_seq: dec.u64()?,
            }),
            2 => Ok(Self::HumanEnrolled {
                key_id: dec.fixed::<16>()?,
            }),
            3 => Ok(Self::ClaimRetracted {
                claim_id: dec.u64()?,
                claims_seq: dec.u64()?,
            }),
            4 => Ok(Self::Error(dec.typed_error()?)),
            t => Err(WireError::UnknownTag(t)),
        }
    }
}

impl WireCodec for WorkerRequest {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        match self {
            Self::SliceScan {
                binary_sha256,
                file_size,
            } => {
                enc.put_u8(1);
                enc.put_raw(binary_sha256.as_bytes());
                enc.put_u64(*file_size);
            }
            Self::AnalyzeT0T1 {
                slice_sha256,
                slice_id,
                slice_offset,
                slice_len,
            } => {
                enc.put_u8(2);
                enc.put_raw(slice_sha256.as_bytes());
                enc.put_slice_id(*slice_id);
                enc.put_u64(*slice_offset);
                enc.put_u64(*slice_len);
            }
            Self::DecompileT2 {
                slice_sha256,
                entry_va,
            } => {
                enc.put_u8(3);
                enc.put_raw(slice_sha256.as_bytes());
                enc.put_u64(*entry_va);
            }
            Self::DecompileT3 {
                slice_sha256,
                entry_va,
            } => {
                enc.put_u8(4);
                enc.put_raw(slice_sha256.as_bytes());
                enc.put_u64(*entry_va);
            }
            Self::MechCheck {
                slice_sha256,
                entry_va,
                claim_kind,
                value,
            } => {
                if value.kind() != *claim_kind {
                    return Err(WireError::InvalidField);
                }
                enc.put_u8(5);
                enc.put_raw(slice_sha256.as_bytes());
                enc.put_u64(*entry_va);
                enc.put_u8(claim_kind.as_u8());
                enc.put_claim_value(value)?;
            }
            Self::VerifyCheck {
                nonce,
                seed,
                fn_id,
                expected_fn_hash,
                mode,
                claim_value,
                min_block_coverage_bps,
                max_cases,
            } => {
                enc.put_u8(6);
                enc.put_raw(nonce);
                enc.put_raw(seed);
                enc.put_fn_id(fn_id);
                enc.put_fn_content_hash(expected_fn_hash);
                enc.put_u8(mode.as_u8());
                enc.put_claim_value(claim_value)?;
                enc.put_u32(*min_block_coverage_bps);
                enc.put_u32(*max_cases);
            }
        }
        Ok(())
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.u8()? {
            1 => Ok(Self::SliceScan {
                binary_sha256: BinarySha256::from_bytes(dec.fixed::<32>()?),
                file_size: dec.u64()?,
            }),
            2 => Ok(Self::AnalyzeT0T1 {
                slice_sha256: SliceSha256::from_bytes(dec.fixed::<32>()?),
                slice_id: dec.slice_id()?,
                slice_offset: dec.u64()?,
                slice_len: dec.u64()?,
            }),
            3 => Ok(Self::DecompileT2 {
                slice_sha256: SliceSha256::from_bytes(dec.fixed::<32>()?),
                entry_va: dec.u64()?,
            }),
            4 => Ok(Self::DecompileT3 {
                slice_sha256: SliceSha256::from_bytes(dec.fixed::<32>()?),
                entry_va: dec.u64()?,
            }),
            5 => {
                let slice_sha256 = SliceSha256::from_bytes(dec.fixed::<32>()?);
                let entry_va = dec.u64()?;
                let claim_kind = ClaimKind::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
                let value = dec.claim_value()?;
                if value.kind() != claim_kind {
                    return Err(WireError::InvalidField);
                }
                Ok(Self::MechCheck {
                    slice_sha256,
                    entry_va,
                    claim_kind,
                    value,
                })
            }
            6 => Ok(Self::VerifyCheck {
                nonce: dec.fixed::<32>()?,
                seed: dec.fixed::<32>()?,
                fn_id: dec.fn_id()?,
                expected_fn_hash: dec.fn_content_hash()?,
                mode: CheckMode::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?,
                claim_value: dec.claim_value()?,
                min_block_coverage_bps: dec.u32()?,
                max_cases: dec.u32()?,
            }),
            t => Err(WireError::UnknownTag(t)),
        }
    }
}

impl WireCodec for WorkerResponse {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        match self {
            Self::SliceTable { format, slices } => {
                enc.put_u8(1);
                enc.put_u8(format.as_u8());
                if slices.len() > MAX_SLICES_PER_BINARY {
                    return Err(WireError::SizeLimitExceeded);
                }
                enc.put_u32(slices.len() as u32);
                for s in slices {
                    enc.put_slice_id(s.slice_id);
                    enc.put_u64(s.offset);
                    enc.put_u64(s.length);
                }
            }
            Self::T0T1Result(facts) => {
                enc.put_u8(2);
                enc.put_u8(facts.format.as_u8());

                if facts.segs.len() > MAX_SEGS
                    || facts.fns.len() > MAX_FNS
                    || facts.calls.len() > MAX_CALLS
                    || facts.xrefs.len() > MAX_XREFS
                    || facts.strs.len() > MAX_STRS
                    || facts.imps.len() > MAX_IMPS
                    || facts.asm_streams.len() > MAX_FN_TOKEN_STREAMS
                {
                    return Err(WireError::SizeLimitExceeded);
                }

                enc.put_u32(facts.segs.len() as u32);
                for s in &facts.segs {
                    enc.put_u64(s.va);
                    enc.put_u64(s.size);
                    enc.put_u64(s.file_off);
                    enc.put_u64(s.file_size);
                    enc.put_u8(s.perms);
                    enc.put_u8(s.kind.as_u8());
                    enc.put_u64(s.slice_offset);
                }

                enc.put_u32(facts.fns.len() as u32);
                for f in &facts.fns {
                    enc.put_u64(f.entry_va);
                    enc.put_u64(f.size);
                    enc.put_bool(f.is_lib);
                    match f.lib_safe_token {
                        Some(idx) => {
                            if safe_token_name(idx).is_none() {
                                return Err(WireError::InvalidToken);
                            }
                            enc.put_u8(1);
                            enc.put_u16(idx);
                        }
                        None => enc.put_u8(0),
                    }
                    enc.put_fn_content_hash(&f.fn_content_hash);
                    enc.put_u32(f.block_count);
                }

                enc.put_u32(facts.calls.len() as u32);
                for c in &facts.calls {
                    enc.put_u64(c.from_va);
                    enc.put_u64(c.to_va);
                    enc.put_u8(c.kind.as_u8());
                }

                enc.put_u32(facts.xrefs.len() as u32);
                for x in &facts.xrefs {
                    enc.put_u64(x.from_va);
                    enc.put_u64(x.to_va);
                    enc.put_u8(x.kind.as_u8());
                }

                enc.put_u32(facts.strs.len() as u32);
                for s in &facts.strs {
                    enc.put_handle(s.handle);
                    match s.va {
                        Some(va) => {
                            enc.put_u8(1);
                            enc.put_u64(va);
                        }
                        None => enc.put_u8(0),
                    }
                    enc.put_u64(s.file_off);
                    enc.put_u32(s.len);
                }

                enc.put_u32(facts.imps.len() as u32);
                for imp in &facts.imps {
                    enc.put_handle(imp.handle);
                    enc.put_u64(imp.va);
                    match imp.safe_token {
                        Some(idx) => {
                            if safe_token_name(idx).is_none() {
                                return Err(WireError::InvalidToken);
                            }
                            enc.put_u8(1);
                            enc.put_u16(idx);
                        }
                        None => enc.put_u8(0),
                    }
                }

                enc.put_u32(facts.asm_streams.len() as u32);
                for stream in &facts.asm_streams {
                    enc.put_u64(stream.entry_va);
                    enc.put_tokens(&stream.tokens)?;
                }
            }
            Self::DecompileResult {
                entry_va,
                engine,
                tokens,
            } => {
                enc.put_u8(3);
                enc.put_u64(*entry_va);
                enc.put_u8(engine.as_u8());
                enc.put_tokens(tokens)?;
            }
            Self::MechCheckResult(res) => {
                enc.put_u8(4);
                enc.put_mech_check_result(*res);
            }
            Self::TypedVerdict(v) => {
                if !v.coverage.is_valid() {
                    return Err(WireError::InvalidField);
                }
                if v.assumptions.len() > MAX_ASSUMPTIONS {
                    return Err(WireError::SizeLimitExceeded);
                }
                for pair in v.assumptions.windows(2) {
                    if pair[0] >= pair[1] {
                        return Err(WireError::InvalidField);
                    }
                }
                enc.put_u8(5);
                enc.put_raw(&v.nonce);
                enc.put_raw(v.slice_sha256.as_bytes());
                enc.put_fn_content_hash(&v.fn_content_hash);
                enc.put_u8(v.target_arch_abi.triple.as_u8());
                enc.put_u8(v.target_arch_abi.data_model.as_u8());
                enc.put_u32(v.coverage.hit_blocks);
                enc.put_u32(v.coverage.total_blocks);
                enc.put_u32(v.cases_run);
                enc.put_u32(v.unsupported_insns);
                enc.put_u32(v.fp_simd_insns);
                enc.put_u32(v.unstubbed_calls);
                enc.put_bool(v.budget_exhausted);
                enc.put_u32(v.assumptions.len() as u32);
                for &a in &v.assumptions {
                    enc.put_u16(a.as_u16());
                }
                enc.put_verdict(v.verdict);
                match &v.fail_feedback {
                    Some(fb) => {
                        if v.verdict != Verdict::Fail {
                            return Err(WireError::InvalidField);
                        }
                        enc.put_u8(1);
                        enc.put_fail_feedback(fb)?;
                    }
                    None => enc.put_u8(0),
                }
            }
            Self::Error(err) => {
                enc.put_u8(6);
                enc.put_typed_error(*err);
            }
        }
        Ok(())
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.u8()? {
            1 => {
                let format =
                    TargetFormatIsa::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
                let count = dec.u32()? as usize;
                if count > MAX_SLICES_PER_BINARY {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut slices = Vec::with_capacity(count);
                for _ in 0..count {
                    slices.push(SliceRecord {
                        slice_id: dec.slice_id()?,
                        offset: dec.u64()?,
                        length: dec.u64()?,
                    });
                }
                Ok(Self::SliceTable { format, slices })
            }
            2 => {
                let format =
                    TargetFormatIsa::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;

                let seg_count = dec.u32()? as usize;
                if seg_count > MAX_SEGS {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut segs = Vec::with_capacity(seg_count.min(256));
                for _ in 0..seg_count {
                    let va = dec.u64()?;
                    let size = dec.u64()?;
                    let file_off = dec.u64()?;
                    let file_size = dec.u64()?;
                    let perms = dec.u8()?;
                    if perms & !0x7 != 0 {
                        return Err(WireError::InvalidField);
                    }
                    let kind = SegKind::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
                    let slice_offset = dec.u64()?;
                    segs.push(SegRecord {
                        va,
                        size,
                        file_off,
                        file_size,
                        perms,
                        kind,
                        slice_offset,
                    });
                }

                let fn_count = dec.u32()? as usize;
                if fn_count > MAX_FNS {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut fns = Vec::with_capacity(fn_count.min(1024));
                for _ in 0..fn_count {
                    let entry_va = dec.u64()?;
                    let size = dec.u64()?;
                    let is_lib = dec.bool()?;
                    let lib_safe_token = if dec.bool()? {
                        let idx = dec.u16()?;
                        if safe_token_name(idx).is_none() {
                            return Err(WireError::InvalidToken);
                        }
                        Some(idx)
                    } else {
                        None
                    };
                    let fn_content_hash = dec.fn_content_hash()?;
                    let block_count = dec.u32()?;
                    fns.push(FnRecord {
                        entry_va,
                        size,
                        is_lib,
                        lib_safe_token,
                        fn_content_hash,
                        block_count,
                    });
                }

                let call_count = dec.u32()? as usize;
                if call_count > MAX_CALLS {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut calls = Vec::with_capacity(call_count.min(1024));
                for _ in 0..call_count {
                    calls.push(CallRecord {
                        from_va: dec.u64()?,
                        to_va: dec.u64()?,
                        kind: CallKind::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?,
                    });
                }

                let xref_count = dec.u32()? as usize;
                if xref_count > MAX_XREFS {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut xrefs = Vec::with_capacity(xref_count.min(1024));
                for _ in 0..xref_count {
                    xrefs.push(XrefRecord {
                        from_va: dec.u64()?,
                        to_va: dec.u64()?,
                        kind: XrefKind::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?,
                    });
                }

                let str_count = dec.u32()? as usize;
                if str_count > MAX_STRS {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut strs = Vec::with_capacity(str_count.min(1024));
                for _ in 0..str_count {
                    let handle = dec.handle()?;
                    if handle.kind != HandleKind::Str {
                        return Err(WireError::InvalidField);
                    }
                    let va = if dec.bool()? { Some(dec.u64()?) } else { None };
                    let file_off = dec.u64()?;
                    let len = dec.u32()?;
                    strs.push(StrRecord {
                        handle,
                        va,
                        file_off,
                        len,
                    });
                }

                let imp_count = dec.u32()? as usize;
                if imp_count > MAX_IMPS {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut imps = Vec::with_capacity(imp_count.min(1024));
                for _ in 0..imp_count {
                    let handle = dec.handle()?;
                    if handle.kind != HandleKind::Sym {
                        return Err(WireError::InvalidField);
                    }
                    let va = dec.u64()?;
                    let safe_token = if dec.bool()? {
                        let idx = dec.u16()?;
                        if safe_token_name(idx).is_none() {
                            return Err(WireError::InvalidToken);
                        }
                        Some(idx)
                    } else {
                        None
                    };
                    imps.push(ImpRecord {
                        handle,
                        va,
                        safe_token,
                    });
                }

                let stream_count = dec.u32()? as usize;
                if stream_count > MAX_FN_TOKEN_STREAMS {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut asm_streams = Vec::with_capacity(stream_count.min(256));
                for _ in 0..stream_count {
                    let entry_va = dec.u64()?;
                    let tokens = dec.tokens()?;
                    asm_streams.push(FnTokenStream { entry_va, tokens });
                }

                Ok(Self::T0T1Result(Box::new(T0T1Facts {
                    format,
                    segs,
                    fns,
                    calls,
                    xrefs,
                    strs,
                    imps,
                    asm_streams,
                })))
            }
            3 => Ok(Self::DecompileResult {
                entry_va: dec.u64()?,
                engine: RenderEngine::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?,
                tokens: dec.tokens()?,
            }),
            4 => Ok(Self::MechCheckResult(dec.mech_check_result()?)),
            5 => {
                let nonce = dec.fixed::<32>()?;
                let slice_sha256 = SliceSha256::from_bytes(dec.fixed::<32>()?);
                let fn_content_hash = dec.fn_content_hash()?;
                let target_arch_abi = TargetArchAbi {
                    triple: TargetTriple::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?,
                    data_model: DataModel::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?,
                };
                let coverage = BlockCoverage {
                    hit_blocks: dec.u32()?,
                    total_blocks: dec.u32()?,
                };
                if !coverage.is_valid() {
                    return Err(WireError::InvalidField);
                }
                let cases_run = dec.u32()?;
                let unsupported_insns = dec.u32()?;
                let fp_simd_insns = dec.u32()?;
                let unstubbed_calls = dec.u32()?;
                let budget_exhausted = dec.bool()?;
                let acount = dec.u32()? as usize;
                if acount > MAX_ASSUMPTIONS {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut assumptions = Vec::with_capacity(acount);
                for _ in 0..acount {
                    assumptions.push(
                        AssumptionCode::from_u16(dec.u16()?).ok_or(WireError::InvalidEnum)?,
                    );
                }
                for pair in assumptions.windows(2) {
                    if pair[0] >= pair[1] {
                        return Err(WireError::InvalidField);
                    }
                }
                let verdict = dec.verdict()?;
                let fail_feedback = if dec.bool()? {
                    if verdict != Verdict::Fail {
                        return Err(WireError::InvalidField);
                    }
                    Some(dec.fail_feedback()?)
                } else {
                    None
                };
                Ok(Self::TypedVerdict(TypedVerdict {
                    nonce,
                    slice_sha256,
                    fn_content_hash,
                    target_arch_abi,
                    coverage,
                    cases_run,
                    unsupported_insns,
                    fp_simd_insns,
                    unstubbed_calls,
                    budget_exhausted,
                    assumptions,
                    verdict,
                    fail_feedback,
                }))
            }
            6 => Ok(Self::Error(dec.typed_error()?)),
            t => Err(WireError::UnknownTag(t)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::{lookup_mnemonic, lookup_register, lookup_safe_token};

    fn roundtrip<T: WireCodec + PartialEq + fmt::Debug>(msg: &T) {
        let bytes = msg.encode_frame().unwrap();
        let decoded = T::decode_frame(&bytes, MAX_FRAME_LEN).unwrap();
        assert_eq!(&decoded, msg);

        // Truncated frame must fail
        for cut in [0, 3, 4, bytes.len() - 1] {
            if cut < bytes.len() {
                assert!(
                    T::decode_frame(&bytes[..cut], MAX_FRAME_LEN).is_err(),
                    "truncation at {cut} should fail"
                );
            }
        }

        // Trailing byte must fail
        let mut extra = bytes.clone();
        extra.push(0xaa);
        assert_eq!(
            T::decode_frame(&extra, MAX_FRAME_LEN).unwrap_err(),
            WireError::TrailingBytes
        );
    }

    #[test]
    fn daemon_protocol_roundtrips() {
        let ws = SliceSha256::digest(b"slice");
        let fn_id = FnId {
            binary_sha256: BinarySha256::digest(b"bin"),
            slice_id: SliceId::Thin,
            entry_va: 0x401000,
        };
        let jid = JobId::from_parts(1_765_000_000_000, [7; 10]).unwrap();

        let reqs = [
            DaemonRequest::Open {
                expected_size: 123_456,
            },
            DaemonRequest::ViewMiss {
                slice_sha256: ws,
                entry_va: 0x401000,
                kind: FnRenderKind::C,
                wait: true,
                timeout_secs: 30,
            },
            DaemonRequest::Claim {
                fn_id,
                slice_sha256: ws,
                base_rev: 2,
                idempotency_key: Sha256::digest(b"idemp"),
                value: ClaimValue::Sig("int foo(const char *s, size_t n)".to_string()),
                propose_human: true,
            },
            DaemonRequest::RetractClaim {
                slice_sha256: ws,
                claim_id: 99,
            },
            DaemonRequest::Check {
                claim_id: 42,
                mode: CheckMode::Equiv,
                wait: true,
                timeout_secs: 120,
            },
            DaemonRequest::Run {
                slice_sha256: ws,
                entry_va: 0x401000,
            },
            DaemonRequest::JobStatus { job_id: jid },
        ];
        for r in &reqs {
            roundtrip(r);
        }

        let resps = [
            DaemonResponse::JobAccepted {
                job_id: jid,
                coalesced: true,
            },
            DaemonResponse::JobStatus {
                job_id: jid,
                kind: JobKind::DecompT2,
                state: JobState::Failed,
                result_id: None,
                error: Some(TypedError::new(ErrorCode::WorkerFailed, 7)),
            },
            DaemonResponse::Unsupported {
                reasons: vec![DegradedReason::PacIgnored],
            },
            DaemonResponse::Error(TypedError::new(ErrorCode::RateLimited, 60)),
        ];
        for r in &resps {
            roundtrip(r);
        }
    }

    #[test]
    fn trust_and_human_protocols_roundtrip_and_enforce_inv_auth_1() {
        let ws = SliceSha256::digest(b"slice");
        let fn_id = FnId {
            binary_sha256: BinarySha256::digest(b"bin"),
            slice_id: SliceId::MachO {
                cputype: 0x0100_000c,
                cpusubtype: 0,
            },
            entry_va: 0x0001_0000_1000,
        };

        let submit = TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: ws,
            base_rev: 0,
            idempotency_key: Sha256::digest(b"k"),
            value: ClaimValue::Name("decode_packet".to_string()),
            claimed_fn_hash: Some(FnContentHash {
                alg: FnHashAlg::LyseFnHashV1,
                hash: Sha256::digest(b"fn-body"),
            }),
            tier: SubmittableClaimTier::Evidenced,
            mech_check: Some(MechCheckResult {
                passed: true,
                reason_code: 0,
                checked_items: 3,
            }),
            propose_human: false,
        }));
        roundtrip(&submit);
        let submit_no_hash = TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: ws,
            base_rev: 1,
            idempotency_key: Sha256::digest(b"k2"),
            value: ClaimValue::Name("decode_packet_2".to_string()),
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Guess,
            mech_check: None,
            propose_human: true,
        }));
        roundtrip(&submit_no_hash);
        roundtrip(&TrustRequest::RetractClaim { claim_id: 5 });
        roundtrip(&TrustRequest::RequestCheck {
            claim_id: 5,
            mode: CheckMode::Bytes,
        });
        roundtrip(&TrustRequest::GetCheckpoint);

        // INV-AUTH-1 wire forgery test: mutate the encoded tier byte from 2 (Evidenced) to 3 (Verified) or 4 (Human).
        let mut forged = submit.encode_frame().unwrap();
        // Layout at end of SubmitClaim: [tier: 1][mech_some: 1][passed: 1][reason: 2][items: 4][propose: 1] -> tier is at len - 10
        let tier_offset = forged.len() - 10;
        assert_eq!(forged[tier_offset], SubmittableClaimTier::Evidenced.as_u8());
        forged[tier_offset] = ClaimTier::Verified.as_u8();
        assert_eq!(
            TrustRequest::decode_frame(&forged, MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidEnum
        );
        forged[tier_offset] = ClaimTier::Human.as_u8();
        assert_eq!(
            TrustRequest::decode_frame(&forged, MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidEnum
        );

        let trust_resps = [
            TrustResponse::ClaimCommitted {
                claim_id: 10,
                rev: 1,
                claims_seq: 55,
                effective_tier: ClaimTier::Evidenced,
                deduplicated: false,
            },
            TrustResponse::ClaimRetracted {
                claim_id: 10,
                claims_seq: 56,
            },
            TrustResponse::CheckCompleted {
                attestation_id: 77,
                claims_seq: 57,
                verdict: Verdict::Fail,
                fail_feedback: Some(FailFeedback {
                    diverging_input: vec![0xde, 0xad, 0xbe, 0xef],
                    observable: ObservableKind::ReturnValue,
                    target_pc: 0x0001_0000_1024,
                }),
            },
            TrustResponse::Checkpoint {
                claims_seq: 57,
                head_hash: Sha256::digest(b"head"),
                signature: [0x55; 64],
            },
            TrustResponse::Error(TypedError::new(ErrorCode::RollbackDetected, 1)),
        ];
        for r in &trust_resps {
            roundtrip(r);
        }

        let human_reqs = [
            HumanRequest::ConfirmProposal {
                proposal_id: 12,
                signature: Some([0xaa; 64]),
            },
            HumanRequest::EnrollHuman {
                public_key: [0xbb; 32],
                key_id: [0xcc; 16],
            },
            HumanRequest::RetractAny {
                claim_id: 99,
                signature: None,
            },
        ];
        for r in &human_reqs {
            roundtrip(r);
        }

        let human_resps = [
            HumanResponse::ProposalConfirmed {
                claim_id: 12,
                rev: 4,
                claims_seq: 88,
            },
            HumanResponse::HumanEnrolled { key_id: [0xcc; 16] },
            HumanResponse::ClaimRetracted {
                claim_id: 99,
                claims_seq: 89,
            },
            HumanResponse::Error(TypedError::new(ErrorCode::Unauthorized, 0)),
        ];
        for r in &human_resps {
            roundtrip(r);
        }
    }

    #[test]
    fn worker_protocol_roundtrips_and_rejects_bad_tokens_and_unknown_tags() {
        let ws = SliceSha256::digest(b"slice");
        let bin = BinarySha256::digest(b"bin");
        let fn_id = FnId {
            binary_sha256: bin,
            slice_id: SliceId::Thin,
            entry_va: 0x401000,
        };
        let fn_hash = FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::digest(b"fn"),
        };

        let reqs = [
            WorkerRequest::SliceScan {
                binary_sha256: bin,
                file_size: 4096,
            },
            WorkerRequest::AnalyzeT0T1 {
                slice_sha256: ws,
                slice_id: SliceId::Thin,
                slice_offset: 0,
                slice_len: 4096,
            },
            WorkerRequest::DecompileT2 {
                slice_sha256: ws,
                entry_va: 0x401000,
            },
            WorkerRequest::DecompileT3 {
                slice_sha256: ws,
                entry_va: 0x401000,
            },
            WorkerRequest::MechCheck {
                slice_sha256: ws,
                entry_va: 0x401000,
                claim_kind: ClaimKind::Type,
                value: ClaimValue::Type("struct s { uint32_t a; };".to_string()),
            },
            WorkerRequest::VerifyCheck {
                nonce: [0x99; 32],
                seed: [0x77; 32],
                fn_id,
                expected_fn_hash: fn_hash,
                mode: CheckMode::Equiv,
                claim_value: ClaimValue::Impl(ImplClaimValue {
                    source: "int f(int x) { return x + 1; }".to_string(),
                    stub_spec: vec![],
                    input_domain: vec![InputParamDomain {
                        param_index: 0,
                        param_type: DomainParamType::I32,
                        min_val: -10,
                        max_val: 10,
                        allow_null: false,
                        boundary_values: vec![-10, 0, 10],
                    }],
                }),
                min_block_coverage_bps: 9000,
                max_cases: 1024,
            },
        ];
        for r in &reqs {
            roundtrip(r);
        }

        let tokens = vec![
            Token::Mnemonic(lookup_mnemonic("mov").unwrap()),
            Token::Layout(Layout::Space),
            Token::Register(lookup_register("rax").unwrap()),
            Token::Punct(Punct::Comma),
            Token::Number {
                value: 0x42,
                width: 64,
                radix: Radix::Hex,
            },
            Token::SafeToken(lookup_safe_token("malloc").unwrap()),
            Token::StrRef(Handle::from_raw_bytes(
                HandleKind::Str,
                HandleLoc::Va(0x402000),
                b"hello",
            )),
            Token::Diag(DiagCode::TailCallDetected),
        ];

        let resps = [
            WorkerResponse::SliceTable {
                format: TargetFormatIsa::ElfX86_64,
                slices: vec![SliceRecord {
                    slice_id: SliceId::Thin,
                    offset: 0,
                    length: 4096,
                }],
            },
            WorkerResponse::T0T1Result(Box::new(T0T1Facts {
                format: TargetFormatIsa::ElfX86_64,
                segs: vec![SegRecord {
                    va: 0x401000,
                    size: 0x1000,
                    file_off: 0x1000,
                    file_size: 0x1000,
                    perms: 5,
                    kind: SegKind::Code,
                    slice_offset: 0,
                }],
                fns: vec![FnRecord {
                    entry_va: 0x401000,
                    size: 64,
                    is_lib: false,
                    lib_safe_token: None,
                    fn_content_hash: fn_hash,
                    block_count: 4,
                }],
                calls: vec![CallRecord {
                    from_va: 0x401010,
                    to_va: 0x402000,
                    kind: CallKind::Direct,
                }],
                xrefs: vec![XrefRecord {
                    from_va: 0x401008,
                    to_va: 0x403000,
                    kind: XrefKind::Read,
                }],
                strs: vec![StrRecord {
                    handle: Handle::from_raw_bytes(
                        HandleKind::Str,
                        HandleLoc::Va(0x403000),
                        b"target str",
                    ),
                    va: Some(0x403000),
                    file_off: 0x2000,
                    len: 10,
                }],
                imps: vec![ImpRecord {
                    handle: Handle::from_raw_bytes(
                        HandleKind::Sym,
                        HandleLoc::Va(0x404000),
                        b"malloc",
                    ),
                    va: 0x404000,
                    safe_token: lookup_safe_token("malloc"),
                }],
                asm_streams: vec![FnTokenStream {
                    entry_va: 0x401000,
                    tokens: tokens.clone(),
                }],
            })),
            WorkerResponse::DecompileResult {
                entry_va: 0x401000,
                engine: RenderEngine::Kuna,
                tokens,
            },
            WorkerResponse::MechCheckResult(MechCheckResult {
                passed: true,
                reason_code: 0,
                checked_items: 2,
            }),
            WorkerResponse::TypedVerdict(TypedVerdict {
                nonce: [0x99; 32],
                slice_sha256: ws,
                fn_content_hash: fn_hash,
                target_arch_abi: TargetArchAbi {
                    triple: TargetTriple::X86_64LinuxGnu,
                    data_model: DataModel::Lp64,
                },
                coverage: BlockCoverage {
                    hit_blocks: 10,
                    total_blocks: 10,
                },
                cases_run: 1024,
                unsupported_insns: 0,
                fp_simd_insns: 0,
                unstubbed_calls: 0,
                budget_exhausted: false,
                assumptions: vec![AssumptionCode::BoundedCorpus, AssumptionCode::NoFloatingPoint],
                verdict: Verdict::Pass,
                fail_feedback: None,
            }),
            WorkerResponse::Error(TypedError::new(ErrorCode::IntegrityFailure, 9)),
        ];
        for r in &resps {
            roundtrip(r);
        }

        // Unknown top-level tag rejected
        let bad_tag = [1u8, 0, 0, 0, 0xfe];
        assert_eq!(
            WorkerResponse::decode_frame(&bad_tag, MAX_FRAME_LEN).unwrap_err(),
            WireError::UnknownTag(0xfe)
        );

        // Out-of-bounds SafeToken index rejected on decode (INV-RED-3)
        let mut bad_tok = Vec::new();
        // frame len = 1 (tag=3) + 8 (entry_va) + 1 (engine=2) + 4 (len=1) + 1 (SafeToken=16) + 2 (idx=0xffff) = 17
        bad_tok.extend_from_slice(&17u32.to_le_bytes());
        bad_tok.push(3); // DecompileResult
        bad_tok.extend_from_slice(&0x401000u64.to_le_bytes());
        bad_tok.push(RenderEngine::Kuna.as_u8());
        bad_tok.extend_from_slice(&1u32.to_le_bytes());
        bad_tok.push(16); // SafeToken
        bad_tok.extend_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(
            WorkerResponse::decode_frame(&bad_tok, MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidToken
        );

        // Oversized frame header rejected before allocation
        let oversized = [0xffu8, 0xff, 0xff, 0x7f, 1];
        assert_eq!(
            DaemonRequest::decode_frame(&oversized, 1024).unwrap_err(),
            WireError::SizeLimitExceeded
        );

        // Stream write_frame / read_frame roundtrip over a real UnixStream::pair
        let (mut tx, mut rx) = std::os::unix::net::UnixStream::pair().unwrap();
        let req = DaemonRequest::Check {
            claim_id: 7,
            mode: CheckMode::Equiv,
            wait: true,
            timeout_secs: 45,
        };
        write_frame(&mut tx, &req).unwrap();
        let got: DaemonRequest = read_frame(&mut rx, 4096).unwrap();
        assert_eq!(got, req);

        // Invalid claim grammar injected directly on the wire is rejected (INV-CLM-1 + INV-RED-1)
        let mut forged_claim = DaemonRequest::Claim {
            fn_id,
            slice_sha256: ws,
            base_rev: 0,
            idempotency_key: Sha256::digest(b"x"),
            value: ClaimValue::Name("valid_name".to_string()),
            propose_human: false,
        }
        .encode_frame()
        .unwrap();
        // Mutate the 'v' of "valid_name" into ';' (illegal in identifier)
        let pos = forged_claim
            .windows(b"valid_name".len())
            .position(|w| w == b"valid_name")
            .unwrap();
        forged_claim[pos] = b';';
        assert_eq!(
            DaemonRequest::decode_frame(&forged_claim, MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidClaim
        );
    }
}
