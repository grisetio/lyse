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

mod sleigh;

pub use sleigh::{
    EvalArg, EvalCaptureRange, EvalFnRequest, EvalFnResult, EvalMemDiff, EvalMode,
    EvalProbeSummary, EvalStatus, EvalTap, EvalTapHit, MAX_CALL_ARGS, MAX_EVAL_ARGS,
    MAX_EVAL_BUF_BYTES, MAX_EVAL_CAPTURE_BYTES, MAX_EVAL_CAPTURES, MAX_EVAL_INSNS,
    MAX_EVAL_MEM_DIFFS, MAX_EVAL_OUT_BUFS, MAX_EVAL_PROBE_BYTES, MAX_EVAL_TAP_BYTES,
    MAX_EVAL_TAP_HITS, MAX_EVAL_TAPS, MAX_SOLVE_BUF_BYTES, MAX_SOLVE_INPUTS, MAX_SOLVE_SOLUTIONS,
    MAX_SOLVE_STAGES, MAX_SOLVE_TIMEOUT_MS, SolveGoal, SolveInputSpec, SolveMode, SolveStatus,
    SolveTransformRequest, SolveTransformResult, SolveUnknownReason, SolvedArg, StageKind,
    TransformStage,
};

/// Default hard outer frame cap (16 MiB).
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
pub const MAX_SLICES_PER_BINARY: usize = 32;
pub const MAX_SEGS: usize = 4096;
pub const MAX_FNS: usize = 262_144;
pub const MAX_CALLS: usize = 1_048_576;
pub const MAX_XREFS: usize = 1_048_576;
pub const MAX_STRS: usize = 262_144;
pub const MAX_IMPS: usize = 65_536;
/// Maximum symbol-table records in one [`T0T1Facts`].
pub const MAX_SYMS_PER_SLICE: usize = 262_144;
/// Maximum entry VAs in one [`WorkerRequest::DecompileT2Batch`] and results in one
/// [`WorkerResponse::DecompileBatchResult`].
pub const MAX_T2_BATCH_VAS: usize = 32;
/// Maximum diagnostics attached to one [`DecompileBatchEntry`].
pub const MAX_DIAGS_PER_BATCH_ENTRY: usize = 64;
pub const MAX_FN_TOKEN_STREAMS: usize = 65_536;
pub const MAX_TOKENS_PER_STREAM: usize = 65_536;
pub const MAX_DEGRADED_REASONS: usize = 8;
/// Cap on opaque fact handles in one [`MobileContainerFacts`].
pub const MAX_MOBILE_FACT_HANDLES: usize = 4096;
/// Cap on bytes in one [`WorkerResponse::SliceChunk`] and on
/// [`WorkerRequest::ExtractContainerSlice`] `max_len`.
pub const MAX_SLICE_CHUNK_BYTES: usize = 4 * 1024 * 1024;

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
    /// The container's main executable is FairPlay-encrypted (`cryptid != 0`); the bytes
    /// are ciphertext and cannot be analyzed.
    FairplayEncrypted = 20,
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
            20 => Some(Self::FairplayEncrypted),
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
            Self::FairplayEncrypted => "E_FAIRPLAY_ENCRYPTED",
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
    /// Redacted handle of the symbol naming this function, if any (`HandleKind::Sym`).
    pub sym: Option<Handle>,
    /// Allowlisted index of that symbol's name, if it is in `SAFE_TOKENS` (INV-RED-3).
    pub sym_safe_token: Option<u16>,
    /// T0/T1 algorithmic landmark bitmask: a subset of [`FN_FLAGS_KNOWN`] (INV-DB-5).
    pub flags: u32,
}

/// [`FnRecord::flags`]: the CFG has a back-edge (loop).
pub const FN_FLAG_LOOP: u32 = 1 << 0;
/// [`FnRecord::flags`]: indirect branch through a jump table (switch).
pub const FN_FLAG_SWITCH: u32 = 1 << 1;
/// [`FnRecord::flags`]: AES / SHA / PCLMUL / CRC32 instructions.
pub const FN_FLAG_CRYPTO_ISA: u32 = 1 << 2;
/// [`FnRecord::flags`]: xref to a known crypto table or IV in read-only data.
pub const FN_FLAG_CRYPTO_CONST: u32 = 1 << 3;
/// [`FnRecord::flags`]: high density of XOR / rotate / shift arithmetic.
pub const FN_FLAG_BITMIX: u32 = 1 << 4;
/// [`FnRecord::flags`]: data xref into a read-only data segment.
pub const FN_FLAG_RODATA_REF: u32 = 1 << 5;
/// Union of every defined `FN_FLAG_*` bit. The wire rejects any other bit.
pub const FN_FLAGS_KNOWN: u32 = FN_FLAG_LOOP
    | FN_FLAG_SWITCH
    | FN_FLAG_CRYPTO_ISA
    | FN_FLAG_CRYPTO_CONST
    | FN_FLAG_BITMIX
    | FN_FLAG_RODATA_REF;

/// Canonical closed ASCII label for each `FN_FLAG_*` bit, in ascending bit order.
pub const FN_FLAG_LABELS: [(u32, &str); 6] = [
    (FN_FLAG_LOOP, "loop"),
    (FN_FLAG_SWITCH, "switch"),
    (FN_FLAG_CRYPTO_ISA, "crypto-isa"),
    (FN_FLAG_CRYPTO_CONST, "crypto-const"),
    (FN_FLAG_BITMIX, "bitmix"),
    (FN_FLAG_RODATA_REF, "rodata"),
];

/// Labels of the known bits set in `flags`, in ascending bit order. Unknown bits are ignored.
pub fn fn_flags_labels(flags: u32) -> Vec<&'static str> {
    FN_FLAG_LABELS
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|&(_, label)| label)
        .collect()
}

/// Render `flags` as comma-joined labels (`"loop,switch"`), or `"-"` when no known bit is set.
pub fn format_fn_flags(flags: u32) -> String {
    let labels = fn_flags_labels(flags);
    if labels.is_empty() {
        "-".to_owned()
    } else {
        labels.join(",")
    }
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
    /// VA of the PLT / stub trampoline that calls through this import, if one exists.
    pub stub_va: Option<u64>,
    /// Slice-relative file offset of the import's name bytes.
    pub file_off: u64,
    /// Length of the import's name bytes at `file_off`.
    pub byte_len: u32,
}

/// Redacted symbol-table record (`sym` table, §4.2, INV-DB-5).
///
/// The name never crosses the wire: only its canonical handle, its location, and its
/// `SAFE_TOKENS` index when allowlisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymRecord {
    /// Always `HandleKind::Sym`.
    pub handle: Handle,
    /// Symbol value as a VA; `None` for undefined or absolute-less symbols.
    pub va: Option<u64>,
    /// Slice-relative file offset of the symbol's name bytes.
    pub file_off: u64,
    /// Length of the symbol's name bytes at `file_off`.
    pub byte_len: u32,
    pub safe_token: Option<u16>,
}

/// Maximum [`FnImmRecord`]s in one [`T0T1Facts`].
pub const MAX_FN_IMMS: usize = 250_000;
/// Maximum [`FnAlgoRecord`]s in one [`T0T1Facts`].
pub const MAX_FN_ALGOS: usize = 65_536;
/// Highest [`FnBoundsRecord::guard_arg`] the wire accepts.
pub const MAX_BOUNDS_GUARD_ARG: u8 = 6;

/// One immediate operand inside a function (`fn_imm` table, V10 Wave 2, INV-DB-5).
///
/// Numbers only: `val` is the zero-extended immediate, `width` its operand size in
/// bytes (`1 | 2 | 4 | 8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FnImmRecord {
    pub fn_va: u64,
    pub insn_va: u64,
    pub val: u64,
    pub width: u8,
}

impl FnImmRecord {
    /// `true` when `width` is a legal immediate size in bytes.
    pub const fn is_valid_width(width: u8) -> bool {
        matches!(width, 1 | 2 | 4 | 8)
    }
}

/// Closed algorithm-family tag for [`FnAlgoRecord`] (`fn_algo.tag`, INV-DB-5).
///
/// Discriminants are persisted on the wire: append only, never renumber.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlgoTag {
    XxHash64 = 0,
    XxHash32 = 1,
    Murmur3 = 2,
    SipHash = 3,
    Fnv1a = 4,
    SplitMix64 = 5,
    Crc32 = 6,
    Crc32c = 7,
    Adler32 = 8,
    Sha256 = 9,
    Sha1 = 10,
    Sha512 = 11,
    Md5 = 12,
    Blake2 = 13,
    Aes = 14,
    ChaCha = 15,
    Salsa20 = 16,
    Xtea = 17,
    Tea = 18,
    Rc4 = 19,
    Des = 20,
    Blowfish = 21,
    Base64 = 22,
    Zlib = 23,
    SimdVector = 24,
    JumpTable = 25,
    BitmixLoop = 26,
}

impl AlgoTag {
    /// Every tag, in discriminant order.
    pub const ALL: [Self; 27] = [
        Self::XxHash64,
        Self::XxHash32,
        Self::Murmur3,
        Self::SipHash,
        Self::Fnv1a,
        Self::SplitMix64,
        Self::Crc32,
        Self::Crc32c,
        Self::Adler32,
        Self::Sha256,
        Self::Sha1,
        Self::Sha512,
        Self::Md5,
        Self::Blake2,
        Self::Aes,
        Self::ChaCha,
        Self::Salsa20,
        Self::Xtea,
        Self::Tea,
        Self::Rc4,
        Self::Des,
        Self::Blowfish,
        Self::Base64,
        Self::Zlib,
        Self::SimdVector,
        Self::JumpTable,
        Self::BitmixLoop,
    ];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        if (v as usize) < Self::ALL.len() {
            Some(Self::ALL[v as usize])
        } else {
            None
        }
    }

    /// Canonical closed ASCII label stored in `fn_algo.tag`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::XxHash64 => "xxhash64",
            Self::XxHash32 => "xxhash32",
            Self::Murmur3 => "murmur3",
            Self::SipHash => "siphash",
            Self::Fnv1a => "fnv1a",
            Self::SplitMix64 => "splitmix64",
            Self::Crc32 => "crc32",
            Self::Crc32c => "crc32c",
            Self::Adler32 => "adler32",
            Self::Sha256 => "sha256",
            Self::Sha1 => "sha1",
            Self::Sha512 => "sha512",
            Self::Md5 => "md5",
            Self::Blake2 => "blake2",
            Self::Aes => "aes",
            Self::ChaCha => "chacha",
            Self::Salsa20 => "salsa20",
            Self::Xtea => "xtea",
            Self::Tea => "tea",
            Self::Rc4 => "rc4",
            Self::Des => "des",
            Self::Blowfish => "blowfish",
            Self::Base64 => "base64",
            Self::Zlib => "zlib",
            Self::SimdVector => "simd-vector",
            Self::JumpTable => "jump-table",
            Self::BitmixLoop => "bitmix-loop",
        }
    }

    /// Inverse of [`Self::as_str`].
    pub fn from_label(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.as_str() == s)
    }
}

/// Algorithm-family match for one function (`fn_algo` table, V10 Wave 2).
///
/// `hits` of the tag's `total` signature features matched; the wire enforces
/// `0 < hits <= total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FnAlgoRecord {
    pub fn_va: u64,
    pub tag: AlgoTag,
    pub hits: u16,
    pub total: u16,
}

impl FnAlgoRecord {
    /// `true` when `0 < hits <= total`.
    pub const fn is_valid_score(hits: u16, total: u16) -> bool {
        hits > 0 && hits <= total
    }
}

/// Per-function arithmetic profile counters (`fn_profile` table, V10 Wave 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FnProfileRecord {
    pub fn_va: u64,
    pub n_loops: u16,
    pub n_mul: u16,
    pub n_rot: u16,
    pub n_xor: u16,
    pub n_tbl: u16,
    pub n_simd: u16,
}

/// How a length argument is guarded before it reaches a copy sink (`fn_bounds.guard_kind`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BoundsGuardKind {
    None = 0,
    UnsignedRange = 1,
    UnsignedMax = 2,
    SignedMaxNoNegCheck = 3,
}

impl BoundsGuardKind {
    /// Every kind, in discriminant order.
    pub const ALL: [Self; 4] = [
        Self::None,
        Self::UnsignedRange,
        Self::UnsignedMax,
        Self::SignedMaxNoNegCheck,
    ];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        if (v as usize) < Self::ALL.len() {
            Some(Self::ALL[v as usize])
        } else {
            None
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::UnsignedRange => "unsigned-range",
            Self::UnsignedMax => "unsigned-max",
            Self::SignedMaxNoNegCheck => "signed-max-no-neg-check",
        }
    }

    /// Inverse of [`Self::as_str`].
    pub fn from_label(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

/// The copy sink a guarded length flows into (`fn_bounds.sink_kind`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BoundsSinkKind {
    None = 0,
    Memcpy = 1,
    Strcpy = 2,
    Sprintf = 3,
    InlineCopyLoop = 4,
    StackIndexedWrite = 5,
}

impl BoundsSinkKind {
    /// Every kind, in discriminant order.
    pub const ALL: [Self; 6] = [
        Self::None,
        Self::Memcpy,
        Self::Strcpy,
        Self::Sprintf,
        Self::InlineCopyLoop,
        Self::StackIndexedWrite,
    ];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        if (v as usize) < Self::ALL.len() {
            Some(Self::ALL[v as usize])
        } else {
            None
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Memcpy => "memcpy",
            Self::Strcpy => "strcpy",
            Self::Sprintf => "sprintf",
            Self::InlineCopyLoop => "inline-copy",
            Self::StackIndexedWrite => "stack-write",
        }
    }

    /// Inverse of [`Self::as_str`].
    pub fn from_label(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

/// Static stack-bounds verdict for one function (`fn_bounds.verdict`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BoundsVerdict {
    Unknown = 0,
    WithinStackSlot = 1,
    ExceedsStackSlot = 2,
    SignedGuardBypass = 3,
}

impl BoundsVerdict {
    /// Every verdict, in discriminant order.
    pub const ALL: [Self; 4] = [
        Self::Unknown,
        Self::WithinStackSlot,
        Self::ExceedsStackSlot,
        Self::SignedGuardBypass,
    ];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        if (v as usize) < Self::ALL.len() {
            Some(Self::ALL[v as usize])
        } else {
            None
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::WithinStackSlot => "within-stack-slot",
            Self::ExceedsStackSlot => "exceeds-stack-slot",
            Self::SignedGuardBypass => "signed-guard-bypass",
        }
    }

    /// Inverse of [`Self::as_str`].
    pub fn from_label(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// Stack-buffer bounds summary for one function (`fn_bounds` table, V10 Wave 2).
///
/// `buf_slot_off` is the buffer's signed offset in the stack frame. `guard_arg` is the
/// index of the guarded argument; the wire rejects values above [`MAX_BOUNDS_GUARD_ARG`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FnBoundsRecord {
    pub fn_va: u64,
    pub frame_bytes: u32,
    pub buf_slot_off: i32,
    pub buf_slot_bytes: u32,
    pub guard_arg: u8,
    pub guard_kind: BoundsGuardKind,
    pub guard_lo: u64,
    pub guard_hi: u64,
    pub sink_kind: BoundsSinkKind,
    pub verdict: BoundsVerdict,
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
    /// At most [`MAX_SYMS_PER_SLICE`] entries.
    pub syms: Vec<SymRecord>,
    pub asm_streams: Vec<FnTokenStream>,
    /// At most [`MAX_FN_IMMS`] entries.
    pub fn_imms: Vec<FnImmRecord>,
    /// At most [`MAX_FN_ALGOS`] entries.
    pub fn_algos: Vec<FnAlgoRecord>,
    /// At most [`MAX_FNS`] entries.
    pub fn_profiles: Vec<FnProfileRecord>,
    /// At most [`MAX_FNS`] entries.
    pub fn_bounds: Vec<FnBoundsRecord>,
}

impl T0T1Facts {
    /// `true` when no V10 Wave 2 semantic record is present, so the wire omits the
    /// trailing block that carries them.
    fn semantics_empty(&self) -> bool {
        self.fn_imms.is_empty()
            && self.fn_algos.is_empty()
            && self.fn_profiles.is_empty()
            && self.fn_bounds.is_empty()
    }
}

/// Compact handle-index projection of [`T0T1Facts`] for one slice.
///
/// Carries only what a handle index needs (function entry VAs and redacted
/// string / import / symbol records), so consumers never decode `asm_streams`.
/// Wire caps match [`T0T1Facts`]: [`MAX_FNS`], [`MAX_STRS`], [`MAX_IMPS`],
/// [`MAX_SYMS_PER_SLICE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleFacts {
    pub slice_sha256: SliceSha256,
    /// `entry_va` of each [`FnRecord`], in `T0T1Facts::fns` order.
    pub fn_vas: Vec<u64>,
    pub strs: Vec<StrRecord>,
    pub imps: Vec<ImpRecord>,
    pub syms: Vec<SymRecord>,
}

impl HandleFacts {
    /// Project `facts` for the slice identified by `slice_sha256`.
    ///
    /// `T0T1Facts` does not carry its slice identity, so the caller supplies it.
    pub fn from_t0t1(slice_sha256: SliceSha256, facts: &T0T1Facts) -> Self {
        Self {
            slice_sha256,
            fn_vas: facts.fns.iter().map(|f| f.entry_va).collect(),
            strs: facts.strs.clone(),
            imps: facts.imps.clone(),
            syms: facts.syms.clone(),
        }
    }
}

/// One function's result inside [`WorkerResponse::DecompileBatchResult`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecompileBatchEntry {
    pub entry_va: u64,
    /// At most [`MAX_TOKENS_PER_STREAM`] tokens.
    pub tokens: Vec<Token>,
    /// At most [`MAX_DIAGS_PER_BATCH_ENTRY`] codes.
    pub diags: Vec<DiagCode>,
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

/// Mobile application container kind (both are ZIP archives).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContainerKind {
    /// Android application package.
    Apk = 1,
    /// iOS application archive.
    Ipa = 2,
}

impl ContainerKind {
    pub const ALL: [Self; 2] = [Self::Apk, Self::Ipa];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Apk),
            2 => Some(Self::Ipa),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apk => "apk",
            Self::Ipa => "ipa",
        }
    }
}

impl fmt::Display for ContainerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One native code entry embedded in a mobile container (an APK `lib/<abi>/*.so` or an
/// IPA Mach-O). The entry is analyzed as its own sample under its native ISA row.
///
/// Wire rules: `name_handle` is a `Str` handle (the entry name never travels as text),
/// `format` is never a container format, and `entry_index < entry_count`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedSliceMeta {
    /// Index of the entry in the container's central directory.
    pub entry_index: u32,
    pub name_handle: Handle,
    pub format: TargetFormatIsa,
    pub uncompressed_size: u64,
    /// SHA-256 of the uncompressed entry bytes.
    pub sha256: Sha256,
    pub is_primary: bool,
    /// SHA-256 of the entry's basename (the bytes after the last `/`, e.g. `libdemo.so`).
    /// Lets Zone 3 match a slide-loaded module by hash without the soname leaving Zone 2A.
    pub basename_sha256: Sha256,
}

/// Closed structural facts about a mobile container from Zone 2A (counts, bitmasks, and
/// handles only; INV-RED-1).
///
/// Wire rules: at most [`MAX_MOBILE_FACT_HANDLES`] handles, at most
/// [`MAX_SLICES_PER_BINARY`] embedded slices sorted by strictly increasing `entry_index`,
/// and at most one slice marked `is_primary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileContainerFacts {
    pub kind: ContainerKind,
    pub entry_count: u32,
    pub badpack_flags: u32,
    pub signing_scheme_mask: u32,
    pub dex_count: u32,
    pub dex_class_count: u32,
    pub dex_method_count: u32,
    pub axml_permission_count: u32,
    pub axml_component_count: u32,
    pub arsc_entry_count: u32,
    pub info_plist_present: bool,
    pub entitlements_count: u32,
    pub objc_class_count: u32,
    pub objc_method_count: u32,
    pub swift_type_count: u32,
    pub code_sig_flags: u32,
    pub fact_handles: Vec<Handle>,
    pub embedded_slices: Vec<EmbeddedSliceMeta>,
    /// SHA-256 of the APK manifest `package` attribute, so Zone 3 can verify the installed
    /// package without the name leaving Zone 2A. `None` when absent and for IPAs.
    pub package_name_sha256: Option<Sha256>,
}

impl MobileContainerFacts {
    /// Check the wire rules documented on [`MobileContainerFacts`] and [`EmbeddedSliceMeta`].
    fn validate(&self) -> Result<(), WireError> {
        if self.fact_handles.len() > MAX_MOBILE_FACT_HANDLES
            || self.embedded_slices.len() > MAX_SLICES_PER_BINARY
        {
            return Err(WireError::SizeLimitExceeded);
        }
        let mut primaries = 0usize;
        let mut prev_index: Option<u32> = None;
        for s in &self.embedded_slices {
            if s.name_handle.kind != HandleKind::Str
                || matches!(
                    s.format,
                    TargetFormatIsa::AndroidApk | TargetFormatIsa::IosIpa
                )
                || s.entry_index >= self.entry_count
                || prev_index.is_some_and(|p| s.entry_index <= p)
            {
                return Err(WireError::InvalidField);
            }
            prev_index = Some(s.entry_index);
            primaries += usize::from(s.is_primary);
        }
        if primaries > 1 {
            return Err(WireError::InvalidField);
        }
        Ok(())
    }
}

/// `true` when `max_len` is a valid [`WorkerRequest::ExtractContainerSlice`] chunk size.
const fn valid_slice_chunk_len(max_len: u32) -> bool {
    max_len > 0 && (max_len as usize) <= MAX_SLICE_CHUNK_BYTES
}

// ===========================================================================
// Protocol 1: `lysed.sock` (Agent CLI <-> Daemon)
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonRequest {
    /// Sample FD is passed alongside via `SCM_RIGHTS` (§3.6).
    Open {
        expected_size: u64,
    },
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
    JobStatus {
        job_id: JobId,
    },
    /// Wave 2 Zone 3 scripted trace (`lyse run`, §5.7). Answered with [`RunTraceResponse`].
    RunTrace(Zone3TraceRequest),
    /// Wave 2 `fn_content_hash` claim transfer (`lyse claim transfer`, §4.3).
    /// Answered with [`TransferClaimsDaemonResponse`].
    TransferClaims {
        src_slice_sha256: SliceSha256,
        dst_slice_sha256: SliceSha256,
        dry_run: bool,
    },
    /// Block until `job_id` reaches a terminal state or `timeout_secs` elapses, then
    /// answer like [`DaemonRequest::JobStatus`]. The daemon waits on a condition
    /// variable, so clients never poll.
    WaitJob {
        job_id: JobId,
        timeout_secs: u32,
    },
    /// Explicit T3 (`w-ghidra`) decompilation of one function (`lyse view 0xVA --c --t3`).
    /// Answered like [`DaemonRequest::ViewMiss`]: `JobAccepted`, `JobStatus`,
    /// `Unsupported`, or `Error`. Tag 11.
    ViewDeep {
        slice_sha256: SliceSha256,
        entry_va: u64,
        wait: bool,
        timeout_secs: u32,
    },
    /// Opt-in eager whole-binary T2 decompilation of `slice_sha256`
    /// (`lyse open --preanalyze`). Answered like [`DaemonRequest::ViewMiss`]. Tag 12.
    Preanalyze {
        slice_sha256: SliceSha256,
        wait: bool,
        timeout_secs: u32,
    },
    /// Pure-static `w-sleigh` transform solve (§8.1 `solve-transform`). Answered
    /// synchronously, without a job row, by [`DaemonResponse::SolveTransform`],
    /// `Unsupported`, or `Error`. Tag 13.
    SolveTransform(SolveTransformRequest),
    /// Zone 2A `w-sleigh` micro-emulation (§8.1 `eval-fn`, off unless `lysed --enable-eval`).
    /// Answered synchronously, without a job row, by [`DaemonResponse::EvalFn`],
    /// `Unsupported`, or `Error`. Tag 14.
    EvalFn(EvalFnRequest),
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
    /// Reply to [`DaemonRequest::SolveTransform`]. Tag 7 (5 and 6 belong to
    /// [`RunTraceResponse`] and [`TransferClaimsDaemonResponse`]).
    SolveTransform(Box<SolveTransformResult>),
    /// Reply to [`DaemonRequest::EvalFn`]. Tag 8.
    EvalFn(Box<EvalFnResult>),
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
    /// Wave 2 `fn_content_hash` claim transfer (§4.3).
    /// Enforces uniqueness, zero attestation copy, and `<= Evidenced` cap inside Zone 1A.
    TransferClaims(Box<TransferClaimsRequest>),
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
    TransferCompleted(TransferClaimsResponse),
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
    /// Parse a sample already identified as an APK (after `ZipContainerDetected`).
    InspectApk {
        binary_sha256: BinarySha256,
        file_size: u64,
    },
    /// Parse a sample already identified as an IPA (after `ZipContainerDetected`).
    InspectIpa {
        binary_sha256: BinarySha256,
        file_size: u64,
    },
    /// Read up to `max_len` uncompressed bytes of container entry `entry_index`, starting
    /// at `offset`. `max_len` is in `1..=MAX_SLICE_CHUNK_BYTES`.
    ExtractContainerSlice {
        kind: ContainerKind,
        entry_index: u32,
        offset: u64,
        max_len: u32,
    },
    /// Decompile several functions of one slice in a single worker round trip.
    /// `entry_vas` holds `1..=MAX_T2_BATCH_VAS` distinct VAs. Answered with
    /// [`WorkerResponse::DecompileBatchResult`].
    DecompileT2Batch {
        slice_sha256: SliceSha256,
        entry_vas: Vec<u64>,
    },
    /// Zone 2A `w-sleigh` static transform solve. Answered with
    /// [`WorkerResponse::SolveTransform`]. Tag 11.
    SolveTransform(SolveTransformRequest),
    /// Zone 2A `w-sleigh` micro-emulation. Answered with [`WorkerResponse::EvalFn`]. Tag 12.
    EvalFn(EvalFnRequest),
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
    /// `SliceScan` found a ZIP archive. `lysed` routes the sample to `InspectApk` or
    /// `InspectIpa`; neither `lysed` nor `w-native` parses ZIP.
    ZipContainerDetected,
    MobileContainerResult(Box<MobileContainerFacts>),
    /// One chunk of an embedded entry. An empty chunk must set `eof`.
    SliceChunk {
        bytes: Vec<u8>,
        eof: bool,
    },
    /// Results for a [`WorkerRequest::DecompileT2Batch`]: at most [`MAX_T2_BATCH_VAS`]
    /// entries with distinct `entry_va`s.
    DecompileBatchResult {
        engine: RenderEngine,
        results: Vec<DecompileBatchEntry>,
    },
    /// Reply to [`WorkerRequest::SolveTransform`]. Tag 11.
    SolveTransform(Box<SolveTransformResult>),
    /// Reply to [`WorkerRequest::EvalFn`]. Tag 12.
    EvalFn(Box<EvalFnResult>),
}

/// Check that `vas` is non-empty, within `MAX_T2_BATCH_VAS`, and free of duplicates.
fn validate_batch_vas(vas: impl ExactSizeIterator<Item = u64> + Clone) -> Result<(), WireError> {
    let n = vas.len();
    if n > MAX_T2_BATCH_VAS {
        return Err(WireError::SizeLimitExceeded);
    }
    if n == 0 {
        return Err(WireError::InvalidField);
    }
    for (i, a) in vas.clone().enumerate() {
        if vas.clone().skip(i + 1).any(|b| b == a) {
            return Err(WireError::InvalidField);
        }
    }
    Ok(())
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

    fn put_i32(&mut self, v: i32) {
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

    fn put_opt_u64(&mut self, v: Option<u64>) {
        match v {
            Some(v) => {
                self.put_u8(1);
                self.put_u64(v);
            }
            None => self.put_u8(0),
        }
    }

    /// Encode an optional `HandleKind::Sym` handle.
    fn put_opt_sym_handle(&mut self, h: Option<Handle>) -> Result<(), WireError> {
        match h {
            Some(h) => {
                if h.kind != HandleKind::Sym {
                    return Err(WireError::InvalidField);
                }
                self.put_u8(1);
                self.put_handle(h);
            }
            None => self.put_u8(0),
        }
        Ok(())
    }

    /// Encode an [`FnRecord::flags`] bitmask, rejecting bits outside [`FN_FLAGS_KNOWN`].
    fn put_fn_flags(&mut self, flags: u32) -> Result<(), WireError> {
        if flags & !FN_FLAGS_KNOWN != 0 {
            return Err(WireError::InvalidField);
        }
        self.put_u32(flags);
        Ok(())
    }

    /// Encode an optional `SAFE_TOKENS` index, rejecting out-of-table values (INV-RED-3).
    fn put_opt_safe_token(&mut self, idx: Option<u16>) -> Result<(), WireError> {
        match idx {
            Some(idx) => {
                if safe_token_name(idx).is_none() {
                    return Err(WireError::InvalidToken);
                }
                self.put_u8(1);
                self.put_u16(idx);
            }
            None => self.put_u8(0),
        }
        Ok(())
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

    /// `true` when every byte has been consumed.
    fn is_empty(&self) -> bool {
        self.buf.is_empty()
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

    fn i32(&mut self) -> Result<i32, WireError> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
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

    fn opt_u64(&mut self) -> Result<Option<u64>, WireError> {
        Ok(if self.bool()? {
            Some(self.u64()?)
        } else {
            None
        })
    }

    fn sym_handle(&mut self) -> Result<Handle, WireError> {
        let h = self.handle()?;
        if h.kind != HandleKind::Sym {
            return Err(WireError::InvalidField);
        }
        Ok(h)
    }

    fn opt_sym_handle(&mut self) -> Result<Option<Handle>, WireError> {
        Ok(if self.bool()? {
            Some(self.sym_handle()?)
        } else {
            None
        })
    }

    fn opt_safe_token(&mut self) -> Result<Option<u16>, WireError> {
        if !self.bool()? {
            return Ok(None);
        }
        let idx = self.u16()?;
        if safe_token_name(idx).is_none() {
            return Err(WireError::InvalidToken);
        }
        Ok(Some(idx))
    }

    /// Decode an [`FnRecord::flags`] bitmask, rejecting bits outside [`FN_FLAGS_KNOWN`].
    fn fn_flags(&mut self) -> Result<u32, WireError> {
        let flags = self.u32()?;
        if flags & !FN_FLAGS_KNOWN != 0 {
            return Err(WireError::InvalidField);
        }
        Ok(flags)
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
            Self::RunTrace(req) => {
                enc.put_u8(8);
                put_zone3_trace_request(enc, req)?;
            }
            Self::TransferClaims {
                src_slice_sha256,
                dst_slice_sha256,
                dry_run,
            } => {
                enc.put_u8(9);
                enc.put_raw(src_slice_sha256.as_bytes());
                enc.put_raw(dst_slice_sha256.as_bytes());
                enc.put_bool(*dry_run);
            }
            Self::WaitJob {
                job_id,
                timeout_secs,
            } => {
                enc.put_u8(10);
                enc.put_raw(&job_id.to_bytes());
                enc.put_u32(*timeout_secs);
            }
            Self::ViewDeep {
                slice_sha256,
                entry_va,
                wait,
                timeout_secs,
            } => {
                enc.put_u8(11);
                enc.put_raw(slice_sha256.as_bytes());
                enc.put_u64(*entry_va);
                enc.put_bool(*wait);
                enc.put_u32(*timeout_secs);
            }
            Self::Preanalyze {
                slice_sha256,
                wait,
                timeout_secs,
            } => {
                enc.put_u8(12);
                enc.put_raw(slice_sha256.as_bytes());
                enc.put_bool(*wait);
                enc.put_u32(*timeout_secs);
            }
            Self::SolveTransform(req) => {
                enc.put_u8(13);
                sleigh::put_solve_transform_request(enc, req)?;
            }
            Self::EvalFn(req) => {
                enc.put_u8(14);
                sleigh::put_eval_fn_request(enc, req)?;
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
            8 => Ok(Self::RunTrace(get_zone3_trace_request(dec)?)),
            9 => Ok(Self::TransferClaims {
                src_slice_sha256: SliceSha256::from_bytes(dec.fixed::<32>()?),
                dst_slice_sha256: SliceSha256::from_bytes(dec.fixed::<32>()?),
                dry_run: dec.bool()?,
            }),
            10 => Ok(Self::WaitJob {
                job_id: JobId::from_bytes(dec.fixed::<16>()?),
                timeout_secs: dec.u32()?,
            }),
            11 => Ok(Self::ViewDeep {
                slice_sha256: SliceSha256::from_bytes(dec.fixed::<32>()?),
                entry_va: dec.u64()?,
                wait: dec.bool()?,
                timeout_secs: dec.u32()?,
            }),
            12 => Ok(Self::Preanalyze {
                slice_sha256: SliceSha256::from_bytes(dec.fixed::<32>()?),
                wait: dec.bool()?,
                timeout_secs: dec.u32()?,
            }),
            13 => Ok(Self::SolveTransform(sleigh::get_solve_transform_request(
                dec,
            )?)),
            14 => Ok(Self::EvalFn(sleigh::get_eval_fn_request(dec)?)),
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
            Self::SolveTransform(res) => {
                enc.put_u8(7);
                sleigh::put_solve_transform_result(enc, res)?;
            }
            Self::EvalFn(res) => {
                enc.put_u8(8);
                sleigh::put_eval_fn_result(enc, res)?;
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
                    reasons.push(DegradedReason::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?);
                }
                Ok(Self::Unsupported { reasons })
            }
            4 => Ok(Self::Error(dec.typed_error()?)),
            7 => Ok(Self::SolveTransform(Box::new(
                sleigh::get_solve_transform_result(dec)?,
            ))),
            8 => Ok(Self::EvalFn(Box::new(sleigh::get_eval_fn_result(dec)?))),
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
            Self::TransferClaims(req) => {
                enc.put_u8(5);
                put_transfer_claims_request(enc, req)?;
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
            5 => Ok(Self::TransferClaims(Box::new(get_transfer_claims_request(
                dec,
            )?))),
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
            Self::TransferCompleted(resp) => {
                enc.put_u8(6);
                put_transfer_claims_response(enc, resp);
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
            6 => Ok(Self::TransferCompleted(get_transfer_claims_response(dec)?)),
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
            Self::InspectApk {
                binary_sha256,
                file_size,
            } => {
                enc.put_u8(7);
                enc.put_raw(binary_sha256.as_bytes());
                enc.put_u64(*file_size);
            }
            Self::InspectIpa {
                binary_sha256,
                file_size,
            } => {
                enc.put_u8(8);
                enc.put_raw(binary_sha256.as_bytes());
                enc.put_u64(*file_size);
            }
            Self::ExtractContainerSlice {
                kind,
                entry_index,
                offset,
                max_len,
            } => {
                if !valid_slice_chunk_len(*max_len) {
                    return Err(WireError::InvalidField);
                }
                enc.put_u8(9);
                enc.put_u8(kind.as_u8());
                enc.put_u32(*entry_index);
                enc.put_u64(*offset);
                enc.put_u32(*max_len);
            }
            Self::DecompileT2Batch {
                slice_sha256,
                entry_vas,
            } => {
                validate_batch_vas(entry_vas.iter().copied())?;
                enc.put_u8(10);
                enc.put_raw(slice_sha256.as_bytes());
                enc.put_u32(entry_vas.len() as u32);
                for &va in entry_vas {
                    enc.put_u64(va);
                }
            }
            Self::SolveTransform(req) => {
                enc.put_u8(11);
                sleigh::put_solve_transform_request(enc, req)?;
            }
            Self::EvalFn(req) => {
                enc.put_u8(12);
                sleigh::put_eval_fn_request(enc, req)?;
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
            7 => Ok(Self::InspectApk {
                binary_sha256: BinarySha256::from_bytes(dec.fixed::<32>()?),
                file_size: dec.u64()?,
            }),
            8 => Ok(Self::InspectIpa {
                binary_sha256: BinarySha256::from_bytes(dec.fixed::<32>()?),
                file_size: dec.u64()?,
            }),
            9 => {
                let kind = ContainerKind::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
                let entry_index = dec.u32()?;
                let offset = dec.u64()?;
                let max_len = dec.u32()?;
                if !valid_slice_chunk_len(max_len) {
                    return Err(WireError::InvalidField);
                }
                Ok(Self::ExtractContainerSlice {
                    kind,
                    entry_index,
                    offset,
                    max_len,
                })
            }
            10 => {
                let slice_sha256 = SliceSha256::from_bytes(dec.fixed::<32>()?);
                let count = dec.u32()? as usize;
                if count > MAX_T2_BATCH_VAS {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut entry_vas = Vec::with_capacity(count);
                for _ in 0..count {
                    entry_vas.push(dec.u64()?);
                }
                validate_batch_vas(entry_vas.iter().copied())?;
                Ok(Self::DecompileT2Batch {
                    slice_sha256,
                    entry_vas,
                })
            }
            11 => Ok(Self::SolveTransform(sleigh::get_solve_transform_request(
                dec,
            )?)),
            12 => Ok(Self::EvalFn(sleigh::get_eval_fn_request(dec)?)),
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
                    || facts.syms.len() > MAX_SYMS_PER_SLICE
                    || facts.asm_streams.len() > MAX_FN_TOKEN_STREAMS
                    || facts.fn_imms.len() > MAX_FN_IMMS
                    || facts.fn_algos.len() > MAX_FN_ALGOS
                    || facts.fn_profiles.len() > MAX_FNS
                    || facts.fn_bounds.len() > MAX_FNS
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
                    enc.put_opt_safe_token(f.lib_safe_token)?;
                    enc.put_fn_content_hash(&f.fn_content_hash);
                    enc.put_u32(f.block_count);
                    enc.put_opt_sym_handle(f.sym)?;
                    enc.put_opt_safe_token(f.sym_safe_token)?;
                    enc.put_fn_flags(f.flags)?;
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

                put_str_records(enc, &facts.strs)?;
                put_imp_records(enc, &facts.imps)?;
                put_sym_records(enc, &facts.syms)?;

                enc.put_u32(facts.asm_streams.len() as u32);
                for stream in &facts.asm_streams {
                    enc.put_u64(stream.entry_va);
                    enc.put_tokens(&stream.tokens)?;
                }

                // V10 Wave 2 trailer: present only when it carries a record, so frames
                // without semantic facts keep their pre-Wave-2 bytes.
                if !facts.semantics_empty() {
                    put_fn_semantics(enc, facts)?;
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
            Self::ZipContainerDetected => enc.put_u8(7),
            Self::MobileContainerResult(facts) => {
                facts.validate()?;
                enc.put_u8(8);
                enc.put_u8(facts.kind.as_u8());
                enc.put_u32(facts.entry_count);
                enc.put_u32(facts.badpack_flags);
                enc.put_u32(facts.signing_scheme_mask);
                enc.put_u32(facts.dex_count);
                enc.put_u32(facts.dex_class_count);
                enc.put_u32(facts.dex_method_count);
                enc.put_u32(facts.axml_permission_count);
                enc.put_u32(facts.axml_component_count);
                enc.put_u32(facts.arsc_entry_count);
                enc.put_bool(facts.info_plist_present);
                enc.put_u32(facts.entitlements_count);
                enc.put_u32(facts.objc_class_count);
                enc.put_u32(facts.objc_method_count);
                enc.put_u32(facts.swift_type_count);
                enc.put_u32(facts.code_sig_flags);
                enc.put_u32(facts.fact_handles.len() as u32);
                for &h in &facts.fact_handles {
                    enc.put_handle(h);
                }
                enc.put_u32(facts.embedded_slices.len() as u32);
                for s in &facts.embedded_slices {
                    enc.put_u32(s.entry_index);
                    enc.put_handle(s.name_handle);
                    enc.put_u8(s.format.as_u8());
                    enc.put_u64(s.uncompressed_size);
                    enc.put_raw(s.sha256.as_bytes());
                    enc.put_bool(s.is_primary);
                    enc.put_raw(s.basename_sha256.as_bytes());
                }
                match facts.package_name_sha256 {
                    None => enc.put_u8(0),
                    Some(h) => {
                        enc.put_u8(1);
                        enc.put_raw(h.as_bytes());
                    }
                }
            }
            Self::SliceChunk { bytes, eof } => {
                if bytes.is_empty() && !*eof {
                    return Err(WireError::InvalidField);
                }
                enc.put_u8(9);
                enc.put_bytes(bytes, MAX_SLICE_CHUNK_BYTES)?;
                enc.put_bool(*eof);
            }
            Self::DecompileBatchResult { engine, results } => {
                validate_batch_vas(results.iter().map(|r| r.entry_va))?;
                enc.put_u8(10);
                enc.put_u8(engine.as_u8());
                enc.put_u32(results.len() as u32);
                for r in results {
                    if r.diags.len() > MAX_DIAGS_PER_BATCH_ENTRY {
                        return Err(WireError::SizeLimitExceeded);
                    }
                    enc.put_u64(r.entry_va);
                    enc.put_tokens(&r.tokens)?;
                    enc.put_u32(r.diags.len() as u32);
                    for &d in &r.diags {
                        enc.put_u16(d.as_u16());
                    }
                }
            }
            Self::SolveTransform(res) => {
                enc.put_u8(11);
                sleigh::put_solve_transform_result(enc, res)?;
            }
            Self::EvalFn(res) => {
                enc.put_u8(12);
                sleigh::put_eval_fn_result(enc, res)?;
            }
        }
        Ok(())
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.u8()? {
            1 => {
                let format = TargetFormatIsa::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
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
                let format = TargetFormatIsa::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;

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
                    let lib_safe_token = dec.opt_safe_token()?;
                    let fn_content_hash = dec.fn_content_hash()?;
                    let block_count = dec.u32()?;
                    let sym = dec.opt_sym_handle()?;
                    let sym_safe_token = dec.opt_safe_token()?;
                    let flags = dec.fn_flags()?;
                    fns.push(FnRecord {
                        entry_va,
                        size,
                        is_lib,
                        lib_safe_token,
                        fn_content_hash,
                        block_count,
                        sym,
                        sym_safe_token,
                        flags,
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

                let strs = get_str_records(dec)?;
                let imps = get_imp_records(dec)?;
                let syms = get_sym_records(dec)?;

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

                let mut facts = T0T1Facts {
                    format,
                    segs,
                    fns,
                    calls,
                    xrefs,
                    strs,
                    imps,
                    syms,
                    asm_streams,
                    fn_imms: Vec::new(),
                    fn_algos: Vec::new(),
                    fn_profiles: Vec::new(),
                    fn_bounds: Vec::new(),
                };
                if !dec.is_empty() {
                    get_fn_semantics(dec, &mut facts)?;
                }
                Ok(Self::T0T1Result(Box::new(facts)))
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
                    assumptions
                        .push(AssumptionCode::from_u16(dec.u16()?).ok_or(WireError::InvalidEnum)?);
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
            7 => Ok(Self::ZipContainerDetected),
            8 => {
                let kind = ContainerKind::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
                let entry_count = dec.u32()?;
                let badpack_flags = dec.u32()?;
                let signing_scheme_mask = dec.u32()?;
                let dex_count = dec.u32()?;
                let dex_class_count = dec.u32()?;
                let dex_method_count = dec.u32()?;
                let axml_permission_count = dec.u32()?;
                let axml_component_count = dec.u32()?;
                let arsc_entry_count = dec.u32()?;
                let info_plist_present = dec.bool()?;
                let entitlements_count = dec.u32()?;
                let objc_class_count = dec.u32()?;
                let objc_method_count = dec.u32()?;
                let swift_type_count = dec.u32()?;
                let code_sig_flags = dec.u32()?;

                let handle_count = dec.u32()? as usize;
                if handle_count > MAX_MOBILE_FACT_HANDLES {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut fact_handles = Vec::with_capacity(handle_count.min(256));
                for _ in 0..handle_count {
                    fact_handles.push(dec.handle()?);
                }

                let slice_count = dec.u32()? as usize;
                if slice_count > MAX_SLICES_PER_BINARY {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut embedded_slices = Vec::with_capacity(slice_count);
                for _ in 0..slice_count {
                    embedded_slices.push(EmbeddedSliceMeta {
                        entry_index: dec.u32()?,
                        name_handle: dec.handle()?,
                        format: TargetFormatIsa::from_u8(dec.u8()?)
                            .ok_or(WireError::InvalidEnum)?,
                        uncompressed_size: dec.u64()?,
                        sha256: Sha256::from_bytes(dec.fixed::<32>()?),
                        is_primary: dec.bool()?,
                        basename_sha256: Sha256::from_bytes(dec.fixed::<32>()?),
                    });
                }
                let package_name_sha256 = match dec.u8()? {
                    0 => None,
                    1 => Some(Sha256::from_bytes(dec.fixed::<32>()?)),
                    _ => return Err(WireError::InvalidEnum),
                };

                let facts = MobileContainerFacts {
                    kind,
                    entry_count,
                    badpack_flags,
                    signing_scheme_mask,
                    dex_count,
                    dex_class_count,
                    dex_method_count,
                    axml_permission_count,
                    axml_component_count,
                    arsc_entry_count,
                    info_plist_present,
                    entitlements_count,
                    objc_class_count,
                    objc_method_count,
                    swift_type_count,
                    code_sig_flags,
                    fact_handles,
                    embedded_slices,
                    package_name_sha256,
                };
                facts.validate()?;
                Ok(Self::MobileContainerResult(Box::new(facts)))
            }
            9 => {
                let bytes = dec.bytes(MAX_SLICE_CHUNK_BYTES)?;
                let eof = dec.bool()?;
                if bytes.is_empty() && !eof {
                    return Err(WireError::InvalidField);
                }
                Ok(Self::SliceChunk { bytes, eof })
            }
            10 => {
                let engine = RenderEngine::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
                let count = dec.u32()? as usize;
                if count > MAX_T2_BATCH_VAS {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut results = Vec::with_capacity(count);
                for _ in 0..count {
                    let entry_va = dec.u64()?;
                    let tokens = dec.tokens()?;
                    let diag_count = dec.u32()? as usize;
                    if diag_count > MAX_DIAGS_PER_BATCH_ENTRY {
                        return Err(WireError::SizeLimitExceeded);
                    }
                    let mut diags = Vec::with_capacity(diag_count);
                    for _ in 0..diag_count {
                        diags.push(DiagCode::from_u16(dec.u16()?).ok_or(WireError::InvalidEnum)?);
                    }
                    results.push(DecompileBatchEntry {
                        entry_va,
                        tokens,
                        diags,
                    });
                }
                validate_batch_vas(results.iter().map(|r| r.entry_va))?;
                Ok(Self::DecompileBatchResult { engine, results })
            }
            11 => Ok(Self::SolveTransform(Box::new(
                sleigh::get_solve_transform_result(dec)?,
            ))),
            12 => Ok(Self::EvalFn(Box::new(sleigh::get_eval_fn_result(dec)?))),
            t => Err(WireError::UnknownTag(t)),
        }
    }
}

// ===========================================================================
// Protocol 1 extension: Zone 3 scripted traces (`lyse run`, §5.7, §8.2 T4, INV-3-1)
// ===========================================================================
//
// Every type below is closed: enums, numbers, register indexes into the host
// register table (`token::REGISTERS`), SHA-256 blob references, and bounded raw
// memory bytes (rendered as hex only, like `lyse mem`). There is no field that
// carries target-derived free text. Target stdout/stderr bytes stay in the
// content-addressed workspace blob store and travel only as [`TraceBlobRef`].

/// Maximum number of address breakpoints in one [`TraceScript`].
pub const MAX_TRACE_BREAKPOINTS: usize = 64;
/// Maximum number of recorded stops in one trace.
pub const MAX_TRACE_STOPS: u32 = 256;
/// Default number of recorded stops when the agent does not set `--max-stops`.
pub const DEFAULT_TRACE_MAX_STOPS: u32 = 16;
/// Maximum wall-clock budget of one trace (10 minutes).
pub const MAX_TRACE_WALL_MS: u32 = 600_000;
/// Default wall-clock budget of one trace.
pub const DEFAULT_TRACE_WALL_MS: u32 = 30_000;
/// Maximum number of memory probes read at each stop.
pub const MAX_TRACE_MEM_PROBES: usize = 16;
/// Maximum length in bytes of one memory probe.
pub const MAX_TRACE_MEM_PROBE_LEN: u16 = 256;
/// Maximum number of stops that carry a register snapshot.
pub const MAX_TRACE_REG_SNAPSHOTS: u32 = 256;
/// Default number of stops that carry a register snapshot.
pub const DEFAULT_TRACE_REG_SNAPSHOTS: u32 = 8;
/// Maximum number of registers recorded per stop.
pub const MAX_TRACE_REGS_PER_STOP: usize = 64;
/// Maximum number of stack frame PCs recorded per stop.
pub const MAX_TRACE_FRAMES_PER_STOP: usize = 32;
/// Maximum number of output blob references (one per [`TraceOutputStream`]).
pub const MAX_TRACE_OUTPUT_BLOBS: usize = 3;
/// The only zone that may produce a [`TraceSummary`] (INV-3-1).
pub const ZONE3_EVIDENCE_ZONE: u8 = 3;
/// The highest tier any Zone 3 evidence can support (INV-3-1). The type
/// [`SubmittableClaimTier`] has no `Verified` or `Human` variant at all.
pub const ZONE3_MAX_TIER: SubmittableClaimTier = SubmittableClaimTier::Evidenced;

/// Zone 3 detonation backend selected for a trace (§5.4, §5.7).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TraceBackendKind {
    /// Let `lysed` pick: Firecracker, then a cold Linux VM for ELF; Lume for Mach-O.
    Auto = 1,
    /// Firecracker `v1.18.0` with snapshot load/revert (Linux hosts, ELF targets).
    Firecracker = 2,
    /// Lume `0.20.0` with telemetry off and a user-provisioned macOS image (Mach-O targets).
    Lume = 3,
    /// Cold `libkrun` or Apple `container` VM (ELF targets on macOS or Linux hosts).
    ColdLinux = 4,
    /// Virtualized iPhone (IPA targets).
    Vphone = 5,
    /// User-provisioned physical iOS device (IPA targets).
    IosDevice = 6,
    /// Android emulator (APK targets).
    AndroidEmulator = 7,
    /// User-provisioned physical Android device (APK targets).
    AndroidDevice = 8,
}

impl TraceBackendKind {
    pub const ALL: [Self; 8] = [
        Self::Auto,
        Self::Firecracker,
        Self::Lume,
        Self::ColdLinux,
        Self::Vphone,
        Self::IosDevice,
        Self::AndroidEmulator,
        Self::AndroidDevice,
    ];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Auto),
            2 => Some(Self::Firecracker),
            3 => Some(Self::Lume),
            4 => Some(Self::ColdLinux),
            5 => Some(Self::Vphone),
            6 => Some(Self::IosDevice),
            7 => Some(Self::AndroidEmulator),
            8 => Some(Self::AndroidDevice),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Firecracker => "firecracker",
            Self::Lume => "lume",
            Self::ColdLinux => "cold-linux",
            Self::Vphone => "vphone",
            Self::IosDevice => "ios-device",
            Self::AndroidEmulator => "android-emu",
            Self::AndroidDevice => "android-device",
        }
    }

    /// `true` for every backend that can actually run a trace (not `Auto`).
    pub const fn is_concrete(self) -> bool {
        !matches!(self, Self::Auto)
    }
}

impl fmt::Display for TraceBackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::str::FromStr for TraceBackendKind {
    type Err = WireError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(Self::Auto),
            "firecracker" => Ok(Self::Firecracker),
            "lume" => Ok(Self::Lume),
            "cold-linux" => Ok(Self::ColdLinux),
            "vphone" => Ok(Self::Vphone),
            "ios-device" => Ok(Self::IosDevice),
            "android-emu" => Ok(Self::AndroidEmulator),
            "android-device" => Ok(Self::AndroidDevice),
            _ => Err(WireError::InvalidEnum),
        }
    }
}

/// One address breakpoint, in workspace (unslid) virtual addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TraceBreakpoint {
    pub va: u64,
}

/// One memory probe read at every recorded stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TraceMemProbe {
    pub va: u64,
    /// `1..=MAX_TRACE_MEM_PROBE_LEN`.
    pub len: u16,
}

/// Closed, bounded trace script (NG-5: runs to completion, no single-stepping by the agent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceScript {
    /// Record a stop at the program entry before any breakpoint.
    pub stop_on_entry: bool,
    pub breakpoints: Vec<TraceBreakpoint>,
    /// `1..=MAX_TRACE_STOPS`. The trace ends with [`TraceEndReason::MaxStops`] when reached.
    pub max_stops: u32,
    /// `1..=MAX_TRACE_WALL_MS`. The trace ends with [`TraceEndReason::WallTimeout`] when exceeded.
    pub max_wall_ms: u32,
    pub mem_probes: Vec<TraceMemProbe>,
    /// `0..=MAX_TRACE_REG_SNAPSHOTS`. Stops after this count carry no registers.
    pub max_reg_snapshots: u32,
}

impl Default for TraceScript {
    fn default() -> Self {
        Self {
            stop_on_entry: false,
            breakpoints: Vec::new(),
            max_stops: DEFAULT_TRACE_MAX_STOPS,
            max_wall_ms: DEFAULT_TRACE_WALL_MS,
            mem_probes: Vec::new(),
            max_reg_snapshots: DEFAULT_TRACE_REG_SNAPSHOTS,
        }
    }
}

impl TraceScript {
    /// Enforce every cap of the closed schema. Duplicate breakpoints are rejected.
    pub fn validate(&self) -> Result<(), WireError> {
        if self.breakpoints.len() > MAX_TRACE_BREAKPOINTS
            || self.mem_probes.len() > MAX_TRACE_MEM_PROBES
        {
            return Err(WireError::SizeLimitExceeded);
        }
        if self.max_stops == 0 || self.max_stops > MAX_TRACE_STOPS {
            return Err(WireError::InvalidField);
        }
        if self.max_wall_ms == 0 || self.max_wall_ms > MAX_TRACE_WALL_MS {
            return Err(WireError::InvalidField);
        }
        if self.max_reg_snapshots > MAX_TRACE_REG_SNAPSHOTS {
            return Err(WireError::InvalidField);
        }
        for (i, bp) in self.breakpoints.iter().enumerate() {
            if self.breakpoints[..i].contains(bp) {
                return Err(WireError::InvalidField);
            }
        }
        for p in &self.mem_probes {
            if p.len == 0
                || p.len > MAX_TRACE_MEM_PROBE_LEN
                || p.va.checked_add(u64::from(p.len)).is_none()
            {
                return Err(WireError::InvalidField);
            }
        }
        if !self.stop_on_entry && self.breakpoints.is_empty() {
            // A script that can never stop records nothing; reject it as a usage error.
            return Err(WireError::InvalidField);
        }
        Ok(())
    }
}

/// Closed stop reason mapped from the `lldb-dap` `stopped` event.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TraceStopReason {
    Entry = 1,
    Breakpoint = 2,
    Step = 3,
    Exception = 4,
    Pause = 5,
    Signal = 6,
    Exec = 7,
    Other = 8,
}

impl TraceStopReason {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Entry),
            2 => Some(Self::Breakpoint),
            3 => Some(Self::Step),
            4 => Some(Self::Exception),
            5 => Some(Self::Pause),
            6 => Some(Self::Signal),
            7 => Some(Self::Exec),
            8 => Some(Self::Other),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Entry => "entry",
            Self::Breakpoint => "breakpoint",
            Self::Step => "step",
            Self::Exception => "exception",
            Self::Pause => "pause",
            Self::Signal => "signal",
            Self::Exec => "exec",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for TraceStopReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One register value. `reg` indexes the host register table `token::REGISTERS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TraceRegister {
    pub reg: u16,
    pub value: u64,
}

/// Bytes read by one [`TraceMemProbe`] at one stop. Rendered as hex only (R-5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceMemRead {
    pub va: u64,
    pub bytes: Vec<u8>,
}

/// One recorded stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceStopEvent {
    pub reason: TraceStopReason,
    pub thread_id: u64,
    /// Runtime program counter reported by the adapter.
    pub pc: u64,
    /// `pc` translated back to the workspace VA space, when the main image slide is known.
    pub va: Option<u64>,
    pub regs: Vec<TraceRegister>,
    /// Runtime PCs of the innermost stack frames, innermost first.
    pub frames: Vec<u64>,
    pub mem: Vec<TraceMemRead>,
}

/// Program output channel captured into a blob.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TraceOutputStream {
    Stdout = 1,
    Stderr = 2,
    /// Debugger console output. It can echo target-derived names, so it is a blob too.
    Console = 3,
}

impl TraceOutputStream {
    pub const ALL: [Self; 3] = [Self::Stdout, Self::Stderr, Self::Console];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Stdout),
            2 => Some(Self::Stderr),
            3 => Some(Self::Console),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
            Self::Console => "console",
        }
    }
}

impl fmt::Display for TraceOutputStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reference to target output stored as `ws/<slice>/blob/<sha256>` (§5.7, §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TraceBlobRef {
    pub stream: TraceOutputStream,
    /// SHA-256 of the stored blob bytes.
    pub sha256: Sha256,
    /// Total bytes the target wrote on this stream.
    pub len: u64,
    /// `true` when the stored blob holds only the first bytes (capture cap reached).
    pub truncated: bool,
}

impl TraceBlobRef {
    /// Canonical handle `str@fo:0x0#<hash12>` naming this blob (§6.3). The handle hash is
    /// the first 12 hex digits of the SHA-256 of the stored bytes.
    pub fn handle(&self) -> Handle {
        Handle {
            kind: HandleKind::Str,
            loc: HandleLoc::FileOff(0),
            hash6: self.sha256.prefix6(),
        }
    }
}

/// How a trace ended.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TraceEndReason {
    Exited = 1,
    Terminated = 2,
    MaxStops = 3,
    WallTimeout = 4,
    AdapterError = 5,
}

impl TraceEndReason {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Exited),
            2 => Some(Self::Terminated),
            3 => Some(Self::MaxStops),
            4 => Some(Self::WallTimeout),
            5 => Some(Self::AdapterError),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exited => "exited",
            Self::Terminated => "terminated",
            Self::MaxStops => "max_stops",
            Self::WallTimeout => "wall_timeout",
            Self::AdapterError => "adapter_error",
        }
    }
}

impl fmt::Display for TraceEndReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bounded result of one Zone 3 trace (INV-3-1, INV-RED-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceSummary {
    /// Concrete backend that ran the trace (never `Auto`).
    pub backend: TraceBackendKind,
    pub end: TraceEndReason,
    pub exit_code: Option<i32>,
    pub wall_ms: u32,
    pub stops: Vec<TraceStopEvent>,
    pub outputs: Vec<TraceBlobRef>,
    /// Always [`ZONE3_MAX_TIER`]. The type cannot hold `Verified` (INV-3-1).
    pub max_tier: SubmittableClaimTier,
    /// Always [`ZONE3_EVIDENCE_ZONE`].
    pub evidence_zone: u8,
}

impl TraceSummary {
    /// Empty summary with the INV-3-1 constants filled in.
    pub fn new(backend: TraceBackendKind, end: TraceEndReason) -> Self {
        Self {
            backend,
            end,
            exit_code: None,
            wall_ms: 0,
            stops: Vec::new(),
            outputs: Vec::new(),
            max_tier: ZONE3_MAX_TIER,
            evidence_zone: ZONE3_EVIDENCE_ZONE,
        }
    }

    /// Enforce INV-3-1 and every cap of the closed schema.
    pub fn validate(&self) -> Result<(), WireError> {
        if self.max_tier != ZONE3_MAX_TIER || self.evidence_zone != ZONE3_EVIDENCE_ZONE {
            return Err(WireError::InvalidField);
        }
        if !self.backend.is_concrete() {
            return Err(WireError::InvalidField);
        }
        if self.stops.len() > MAX_TRACE_STOPS as usize
            || self.outputs.len() > MAX_TRACE_OUTPUT_BLOBS
        {
            return Err(WireError::SizeLimitExceeded);
        }
        for s in &self.stops {
            if s.regs.len() > MAX_TRACE_REGS_PER_STOP
                || s.frames.len() > MAX_TRACE_FRAMES_PER_STOP
                || s.mem.len() > MAX_TRACE_MEM_PROBES
            {
                return Err(WireError::SizeLimitExceeded);
            }
            for r in &s.regs {
                if crate::token::register_name(r.reg).is_none() {
                    return Err(WireError::InvalidToken);
                }
            }
            for m in &s.mem {
                if m.bytes.len() > usize::from(MAX_TRACE_MEM_PROBE_LEN) {
                    return Err(WireError::SizeLimitExceeded);
                }
            }
        }
        for (i, o) in self.outputs.iter().enumerate() {
            if self.outputs[..i].iter().any(|p| p.stream == o.stream) {
                return Err(WireError::InvalidField);
            }
        }
        Ok(())
    }
}

/// `DaemonRequest::RunTrace` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone3TraceRequest {
    pub slice_sha256: SliceSha256,
    pub backend: TraceBackendKind,
    pub script: TraceScript,
    /// The trace always runs to completion within `script.max_wall_ms`. `wait = false`
    /// is accepted for CLI symmetry; the reply is still the bounded summary.
    pub wait: bool,
}

/// Successful reply to `DaemonRequest::RunTrace`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone3TraceResponse {
    pub slice_sha256: SliceSha256,
    pub summary: TraceSummary,
}

/// Reply frame to `DaemonRequest::RunTrace`.
///
/// Its tags are a compatible extension of [`DaemonResponse`]: `Unsupported` (3) and
/// `Error` (4) encode byte-identically, and `TraceCompleted` uses the new tag 5. Tags 1
/// and 2 (`JobAccepted`, `JobStatus`) are rejected because a trace reply never carries them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunTraceResponse {
    Unsupported { reasons: Vec<DegradedReason> },
    Error(TypedError),
    TraceCompleted(Zone3TraceResponse),
}

impl From<DaemonResponse> for RunTraceResponse {
    /// Map a generic daemon reply onto the trace reply. Job replies become `E_INTERNAL`.
    fn from(resp: DaemonResponse) -> Self {
        match resp {
            DaemonResponse::Unsupported { reasons } => Self::Unsupported { reasons },
            DaemonResponse::Error(e) => Self::Error(e),
            DaemonResponse::JobAccepted { .. }
            | DaemonResponse::JobStatus { .. }
            | DaemonResponse::SolveTransform(_)
            | DaemonResponse::EvalFn(_) => Self::Error(TypedError::new(ErrorCode::Internal, 0)),
        }
    }
}

fn put_trace_script(enc: &mut Encoder, s: &TraceScript) -> Result<(), WireError> {
    s.validate()?;
    enc.put_bool(s.stop_on_entry);
    enc.put_u32(s.breakpoints.len() as u32);
    for bp in &s.breakpoints {
        enc.put_u64(bp.va);
    }
    enc.put_u32(s.max_stops);
    enc.put_u32(s.max_wall_ms);
    enc.put_u32(s.mem_probes.len() as u32);
    for p in &s.mem_probes {
        enc.put_u64(p.va);
        enc.put_u16(p.len);
    }
    enc.put_u32(s.max_reg_snapshots);
    Ok(())
}

fn get_count(dec: &mut Decoder<'_>, cap: usize) -> Result<usize, WireError> {
    let n = dec.u32()? as usize;
    if n > cap {
        return Err(WireError::SizeLimitExceeded);
    }
    Ok(n)
}

// ---------------------------------------------------------------------------
// V10 Wave 2 semantic trailer of `T0T1Facts`: `fn_imm`, `fn_algo`, `fn_profile`,
// `fn_bounds`, each a `u32` count followed by fixed-size records.
//
// The trailer is present iff at least one list is non-empty. A trailer whose four
// counts are all zero is rejected, so every `T0T1Facts` has exactly one encoding.
// ---------------------------------------------------------------------------

fn put_fn_semantics(enc: &mut Encoder, facts: &T0T1Facts) -> Result<(), WireError> {
    if facts.fn_imms.len() > MAX_FN_IMMS
        || facts.fn_algos.len() > MAX_FN_ALGOS
        || facts.fn_profiles.len() > MAX_FNS
        || facts.fn_bounds.len() > MAX_FNS
    {
        return Err(WireError::SizeLimitExceeded);
    }

    enc.put_u32(facts.fn_imms.len() as u32);
    for r in &facts.fn_imms {
        if !FnImmRecord::is_valid_width(r.width) {
            return Err(WireError::InvalidField);
        }
        enc.put_u64(r.fn_va);
        enc.put_u64(r.insn_va);
        enc.put_u64(r.val);
        enc.put_u8(r.width);
    }

    enc.put_u32(facts.fn_algos.len() as u32);
    for r in &facts.fn_algos {
        if !FnAlgoRecord::is_valid_score(r.hits, r.total) {
            return Err(WireError::InvalidField);
        }
        enc.put_u64(r.fn_va);
        enc.put_u8(r.tag.as_u8());
        enc.put_u16(r.hits);
        enc.put_u16(r.total);
    }

    enc.put_u32(facts.fn_profiles.len() as u32);
    for r in &facts.fn_profiles {
        enc.put_u64(r.fn_va);
        enc.put_u16(r.n_loops);
        enc.put_u16(r.n_mul);
        enc.put_u16(r.n_rot);
        enc.put_u16(r.n_xor);
        enc.put_u16(r.n_tbl);
        enc.put_u16(r.n_simd);
    }

    enc.put_u32(facts.fn_bounds.len() as u32);
    for r in &facts.fn_bounds {
        if r.guard_arg > MAX_BOUNDS_GUARD_ARG {
            return Err(WireError::InvalidField);
        }
        enc.put_u64(r.fn_va);
        enc.put_u32(r.frame_bytes);
        enc.put_i32(r.buf_slot_off);
        enc.put_u32(r.buf_slot_bytes);
        enc.put_u8(r.guard_arg);
        enc.put_u8(r.guard_kind.as_u8());
        enc.put_u64(r.guard_lo);
        enc.put_u64(r.guard_hi);
        enc.put_u8(r.sink_kind.as_u8());
        enc.put_u8(r.verdict.as_u8());
    }
    Ok(())
}

fn get_fn_semantics(dec: &mut Decoder<'_>, facts: &mut T0T1Facts) -> Result<(), WireError> {
    let n = get_count(dec, MAX_FN_IMMS)?;
    facts.fn_imms.reserve(n.min(1024));
    for _ in 0..n {
        let fn_va = dec.u64()?;
        let insn_va = dec.u64()?;
        let val = dec.u64()?;
        let width = dec.u8()?;
        if !FnImmRecord::is_valid_width(width) {
            return Err(WireError::InvalidField);
        }
        facts.fn_imms.push(FnImmRecord {
            fn_va,
            insn_va,
            val,
            width,
        });
    }

    let n = get_count(dec, MAX_FN_ALGOS)?;
    facts.fn_algos.reserve(n.min(1024));
    for _ in 0..n {
        let fn_va = dec.u64()?;
        let tag = AlgoTag::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
        let hits = dec.u16()?;
        let total = dec.u16()?;
        if !FnAlgoRecord::is_valid_score(hits, total) {
            return Err(WireError::InvalidField);
        }
        facts.fn_algos.push(FnAlgoRecord {
            fn_va,
            tag,
            hits,
            total,
        });
    }

    let n = get_count(dec, MAX_FNS)?;
    facts.fn_profiles.reserve(n.min(1024));
    for _ in 0..n {
        facts.fn_profiles.push(FnProfileRecord {
            fn_va: dec.u64()?,
            n_loops: dec.u16()?,
            n_mul: dec.u16()?,
            n_rot: dec.u16()?,
            n_xor: dec.u16()?,
            n_tbl: dec.u16()?,
            n_simd: dec.u16()?,
        });
    }

    let n = get_count(dec, MAX_FNS)?;
    facts.fn_bounds.reserve(n.min(1024));
    for _ in 0..n {
        let fn_va = dec.u64()?;
        let frame_bytes = dec.u32()?;
        let buf_slot_off = dec.i32()?;
        let buf_slot_bytes = dec.u32()?;
        let guard_arg = dec.u8()?;
        if guard_arg > MAX_BOUNDS_GUARD_ARG {
            return Err(WireError::InvalidField);
        }
        let guard_kind = BoundsGuardKind::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
        let guard_lo = dec.u64()?;
        let guard_hi = dec.u64()?;
        let sink_kind = BoundsSinkKind::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
        let verdict = BoundsVerdict::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
        facts.fn_bounds.push(FnBoundsRecord {
            fn_va,
            frame_bytes,
            buf_slot_off,
            buf_slot_bytes,
            guard_arg,
            guard_kind,
            guard_lo,
            guard_hi,
            sink_kind,
            verdict,
        });
    }

    // Non-canonical: an all-empty trailer must be omitted, not sent as four zeros.
    if facts.semantics_empty() {
        return Err(WireError::InvalidField);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Redacted `str` / `imp` / `sym` record lists, shared by `T0T1Facts` and
// `HandleFacts` so both carry byte-identical record encodings.
// ---------------------------------------------------------------------------

fn put_str_records(enc: &mut Encoder, strs: &[StrRecord]) -> Result<(), WireError> {
    if strs.len() > MAX_STRS {
        return Err(WireError::SizeLimitExceeded);
    }
    enc.put_u32(strs.len() as u32);
    for s in strs {
        if s.handle.kind != HandleKind::Str {
            return Err(WireError::InvalidField);
        }
        enc.put_handle(s.handle);
        enc.put_opt_u64(s.va);
        enc.put_u64(s.file_off);
        enc.put_u32(s.len);
    }
    Ok(())
}

fn get_str_records(dec: &mut Decoder<'_>) -> Result<Vec<StrRecord>, WireError> {
    let n = get_count(dec, MAX_STRS)?;
    let mut strs = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        let handle = dec.handle()?;
        if handle.kind != HandleKind::Str {
            return Err(WireError::InvalidField);
        }
        strs.push(StrRecord {
            handle,
            va: dec.opt_u64()?,
            file_off: dec.u64()?,
            len: dec.u32()?,
        });
    }
    Ok(strs)
}

fn put_imp_records(enc: &mut Encoder, imps: &[ImpRecord]) -> Result<(), WireError> {
    if imps.len() > MAX_IMPS {
        return Err(WireError::SizeLimitExceeded);
    }
    enc.put_u32(imps.len() as u32);
    for imp in imps {
        if imp.handle.kind != HandleKind::Sym {
            return Err(WireError::InvalidField);
        }
        enc.put_handle(imp.handle);
        enc.put_u64(imp.va);
        enc.put_opt_safe_token(imp.safe_token)?;
        enc.put_opt_u64(imp.stub_va);
        enc.put_u64(imp.file_off);
        enc.put_u32(imp.byte_len);
    }
    Ok(())
}

fn get_imp_records(dec: &mut Decoder<'_>) -> Result<Vec<ImpRecord>, WireError> {
    let n = get_count(dec, MAX_IMPS)?;
    let mut imps = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        imps.push(ImpRecord {
            handle: dec.sym_handle()?,
            va: dec.u64()?,
            safe_token: dec.opt_safe_token()?,
            stub_va: dec.opt_u64()?,
            file_off: dec.u64()?,
            byte_len: dec.u32()?,
        });
    }
    Ok(imps)
}

fn put_sym_records(enc: &mut Encoder, syms: &[SymRecord]) -> Result<(), WireError> {
    if syms.len() > MAX_SYMS_PER_SLICE {
        return Err(WireError::SizeLimitExceeded);
    }
    enc.put_u32(syms.len() as u32);
    for sym in syms {
        if sym.handle.kind != HandleKind::Sym {
            return Err(WireError::InvalidField);
        }
        enc.put_handle(sym.handle);
        enc.put_opt_u64(sym.va);
        enc.put_u64(sym.file_off);
        enc.put_u32(sym.byte_len);
        enc.put_opt_safe_token(sym.safe_token)?;
    }
    Ok(())
}

fn get_sym_records(dec: &mut Decoder<'_>) -> Result<Vec<SymRecord>, WireError> {
    let n = get_count(dec, MAX_SYMS_PER_SLICE)?;
    let mut syms = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        syms.push(SymRecord {
            handle: dec.sym_handle()?,
            va: dec.opt_u64()?,
            file_off: dec.u64()?,
            byte_len: dec.u32()?,
            safe_token: dec.opt_safe_token()?,
        });
    }
    Ok(syms)
}

/// Wire layout: `slice_sha256[32]`, `u32` count + `u64` VAs, then the `str`, `imp`, and
/// `sym` record lists exactly as encoded inside `WorkerResponse::T0T1Result`.
impl WireCodec for HandleFacts {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        if self.fn_vas.len() > MAX_FNS {
            return Err(WireError::SizeLimitExceeded);
        }
        enc.put_raw(self.slice_sha256.as_bytes());
        enc.put_u32(self.fn_vas.len() as u32);
        for &va in &self.fn_vas {
            enc.put_u64(va);
        }
        put_str_records(enc, &self.strs)?;
        put_imp_records(enc, &self.imps)?;
        put_sym_records(enc, &self.syms)
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        let slice_sha256 = SliceSha256::from_bytes(dec.fixed::<32>()?);
        let n = get_count(dec, MAX_FNS)?;
        let mut fn_vas = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            fn_vas.push(dec.u64()?);
        }
        Ok(Self {
            slice_sha256,
            fn_vas,
            strs: get_str_records(dec)?,
            imps: get_imp_records(dec)?,
            syms: get_sym_records(dec)?,
        })
    }
}

fn get_trace_script(dec: &mut Decoder<'_>) -> Result<TraceScript, WireError> {
    let stop_on_entry = dec.bool()?;
    let n = get_count(dec, MAX_TRACE_BREAKPOINTS)?;
    let mut breakpoints = Vec::with_capacity(n);
    for _ in 0..n {
        breakpoints.push(TraceBreakpoint { va: dec.u64()? });
    }
    let max_stops = dec.u32()?;
    let max_wall_ms = dec.u32()?;
    let n = get_count(dec, MAX_TRACE_MEM_PROBES)?;
    let mut mem_probes = Vec::with_capacity(n);
    for _ in 0..n {
        mem_probes.push(TraceMemProbe {
            va: dec.u64()?,
            len: dec.u16()?,
        });
    }
    let max_reg_snapshots = dec.u32()?;
    let script = TraceScript {
        stop_on_entry,
        breakpoints,
        max_stops,
        max_wall_ms,
        mem_probes,
        max_reg_snapshots,
    };
    script.validate()?;
    Ok(script)
}

fn put_trace_summary(enc: &mut Encoder, s: &TraceSummary) -> Result<(), WireError> {
    s.validate()?;
    enc.put_u8(s.backend.as_u8());
    enc.put_u8(s.end.as_u8());
    match s.exit_code {
        Some(c) => {
            enc.put_u8(1);
            enc.put_u32(c as u32);
        }
        None => enc.put_u8(0),
    }
    enc.put_u32(s.wall_ms);
    enc.put_u32(s.stops.len() as u32);
    for st in &s.stops {
        enc.put_u8(st.reason.as_u8());
        enc.put_u64(st.thread_id);
        enc.put_u64(st.pc);
        match st.va {
            Some(va) => {
                enc.put_u8(1);
                enc.put_u64(va);
            }
            None => enc.put_u8(0),
        }
        enc.put_u32(st.regs.len() as u32);
        for r in &st.regs {
            enc.put_u16(r.reg);
            enc.put_u64(r.value);
        }
        enc.put_u32(st.frames.len() as u32);
        for &f in &st.frames {
            enc.put_u64(f);
        }
        enc.put_u32(st.mem.len() as u32);
        for m in &st.mem {
            enc.put_u64(m.va);
            enc.put_bytes(&m.bytes, usize::from(MAX_TRACE_MEM_PROBE_LEN))?;
        }
    }
    enc.put_u32(s.outputs.len() as u32);
    for o in &s.outputs {
        enc.put_u8(o.stream.as_u8());
        enc.put_raw(o.sha256.as_bytes());
        enc.put_u64(o.len);
        enc.put_bool(o.truncated);
    }
    enc.put_u8(s.max_tier.as_u8());
    enc.put_u8(s.evidence_zone);
    Ok(())
}

fn get_trace_summary(dec: &mut Decoder<'_>) -> Result<TraceSummary, WireError> {
    let backend = TraceBackendKind::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
    let end = TraceEndReason::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
    let exit_code = if dec.bool()? {
        Some(dec.u32()? as i32)
    } else {
        None
    };
    let wall_ms = dec.u32()?;
    let n = get_count(dec, MAX_TRACE_STOPS as usize)?;
    let mut stops = Vec::with_capacity(n);
    for _ in 0..n {
        let reason = TraceStopReason::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
        let thread_id = dec.u64()?;
        let pc = dec.u64()?;
        let va = if dec.bool()? { Some(dec.u64()?) } else { None };
        let nr = get_count(dec, MAX_TRACE_REGS_PER_STOP)?;
        let mut regs = Vec::with_capacity(nr);
        for _ in 0..nr {
            regs.push(TraceRegister {
                reg: dec.u16()?,
                value: dec.u64()?,
            });
        }
        let nf = get_count(dec, MAX_TRACE_FRAMES_PER_STOP)?;
        let mut frames = Vec::with_capacity(nf);
        for _ in 0..nf {
            frames.push(dec.u64()?);
        }
        let nm = get_count(dec, MAX_TRACE_MEM_PROBES)?;
        let mut mem = Vec::with_capacity(nm);
        for _ in 0..nm {
            mem.push(TraceMemRead {
                va: dec.u64()?,
                bytes: dec.bytes(usize::from(MAX_TRACE_MEM_PROBE_LEN))?,
            });
        }
        stops.push(TraceStopEvent {
            reason,
            thread_id,
            pc,
            va,
            regs,
            frames,
            mem,
        });
    }
    let n = get_count(dec, MAX_TRACE_OUTPUT_BLOBS)?;
    let mut outputs = Vec::with_capacity(n);
    for _ in 0..n {
        outputs.push(TraceBlobRef {
            stream: TraceOutputStream::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?,
            sha256: Sha256::from_bytes(dec.fixed::<32>()?),
            len: dec.u64()?,
            truncated: dec.bool()?,
        });
    }
    // INV-3-1: anything other than `Evidenced` (including `Guess`) is rejected on the wire.
    let max_tier = SubmittableClaimTier::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?;
    let evidence_zone = dec.u8()?;
    let summary = TraceSummary {
        backend,
        end,
        exit_code,
        wall_ms,
        stops,
        outputs,
        max_tier,
        evidence_zone,
    };
    summary.validate()?;
    Ok(summary)
}

fn put_zone3_trace_request(enc: &mut Encoder, r: &Zone3TraceRequest) -> Result<(), WireError> {
    enc.put_raw(r.slice_sha256.as_bytes());
    enc.put_u8(r.backend.as_u8());
    put_trace_script(enc, &r.script)?;
    enc.put_bool(r.wait);
    Ok(())
}

fn get_zone3_trace_request(dec: &mut Decoder<'_>) -> Result<Zone3TraceRequest, WireError> {
    Ok(Zone3TraceRequest {
        slice_sha256: SliceSha256::from_bytes(dec.fixed::<32>()?),
        backend: TraceBackendKind::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?,
        script: get_trace_script(dec)?,
        wait: dec.bool()?,
    })
}

impl WireCodec for Zone3TraceRequest {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        put_zone3_trace_request(enc, self)
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        get_zone3_trace_request(dec)
    }
}

impl WireCodec for TraceSummary {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        put_trace_summary(enc, self)
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        get_trace_summary(dec)
    }
}

impl WireCodec for RunTraceResponse {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        match self {
            Self::Unsupported { reasons } => {
                DaemonResponse::Unsupported {
                    reasons: reasons.clone(),
                }
                .encode_body(enc)?;
            }
            Self::Error(err) => DaemonResponse::Error(*err).encode_body(enc)?,
            Self::TraceCompleted(resp) => {
                enc.put_u8(5);
                enc.put_raw(resp.slice_sha256.as_bytes());
                put_trace_summary(enc, &resp.summary)?;
            }
        }
        Ok(())
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.u8()? {
            3 => {
                let count = get_count(dec, MAX_DEGRADED_REASONS)?;
                let mut reasons = Vec::with_capacity(count);
                for _ in 0..count {
                    reasons.push(DegradedReason::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?);
                }
                Ok(Self::Unsupported { reasons })
            }
            4 => Ok(Self::Error(dec.typed_error()?)),
            5 => Ok(Self::TraceCompleted(Zone3TraceResponse {
                slice_sha256: SliceSha256::from_bytes(dec.fixed::<32>()?),
                summary: get_trace_summary(dec)?,
            })),
            t => Err(WireError::UnknownTag(t)),
        }
    }
}

// ===========================================================================
// Wave 2 `fn_content_hash` claim transfer (§4.3, §9.4, INV-RED-1)
// ===========================================================================

/// Maximum function entries carried in one side of a [`TransferClaimsRequest`].
pub const MAX_TRANSFER_FNS: usize = MAX_FNS;

/// Authoritative `(fn_id, fn_content_hash)` entry read by `lysed` from `facts.db` (§4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferFnEntry {
    pub fn_id: FnId,
    pub fn_content_hash: FnContentHash,
}

/// Request sent by `lysed` to `lyse-trustd` to transfer claims between slices by unique
/// `LyseFnHashV1` `fn_content_hash` (§4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferClaimsRequest {
    pub src_slice_sha256: SliceSha256,
    pub dst_slice_sha256: SliceSha256,
    pub src_fns: Vec<TransferFnEntry>,
    pub dst_fns: Vec<TransferFnEntry>,
    pub dry_run: bool,
}

impl TransferClaimsRequest {
    /// Enforce closed size caps on both function tables.
    pub fn validate(&self) -> Result<(), WireError> {
        if self.src_fns.len() > MAX_TRANSFER_FNS || self.dst_fns.len() > MAX_TRANSFER_FNS {
            return Err(WireError::SizeLimitExceeded);
        }
        Ok(())
    }
}

/// Closed summary returned by `lyse-trustd` and `lysed` for a claim transfer (§4.3).
///
/// Zero free text is transmitted; every field is a hash, counter, sequence number, or flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferClaimsResponse {
    pub src_slice_sha256: SliceSha256,
    pub dst_slice_sha256: SliceSha256,
    pub claims_seq: u64,
    pub dry_run: bool,
    pub matched_fns: u32,
    pub transferred_claims: u32,
    pub downgraded_from_verified: u32,
    pub downgraded_from_human: u32,
    pub skipped_ambiguous: u32,
    pub skipped_unmatched: u32,
    pub skipped_existing: u32,
    pub skipped_refuted: u32,
    pub skipped_invalid_hash: u32,
}

/// Reply frame to `DaemonRequest::TransferClaims`.
///
/// Shares tags `3` (`Unsupported`) and `4` (`Error`) byte-identically with [`DaemonResponse`],
/// and uses tag `6` for `TransferCompleted` (non-overlapping with `DaemonResponse` `1..=4` and
/// `RunTraceResponse` `5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferClaimsDaemonResponse {
    Unsupported { reasons: Vec<DegradedReason> },
    Error(TypedError),
    TransferCompleted(TransferClaimsResponse),
}

impl From<DaemonResponse> for TransferClaimsDaemonResponse {
    fn from(resp: DaemonResponse) -> Self {
        match resp {
            DaemonResponse::Unsupported { reasons } => Self::Unsupported { reasons },
            DaemonResponse::Error(e) => Self::Error(e),
            DaemonResponse::JobAccepted { .. }
            | DaemonResponse::JobStatus { .. }
            | DaemonResponse::SolveTransform(_)
            | DaemonResponse::EvalFn(_) => Self::Error(TypedError::new(ErrorCode::Internal, 0)),
        }
    }
}

fn put_transfer_claims_request(
    enc: &mut Encoder,
    req: &TransferClaimsRequest,
) -> Result<(), WireError> {
    req.validate()?;
    enc.put_raw(req.src_slice_sha256.as_bytes());
    enc.put_raw(req.dst_slice_sha256.as_bytes());
    enc.put_u32(req.src_fns.len() as u32);
    for entry in &req.src_fns {
        enc.put_fn_id(&entry.fn_id);
        enc.put_fn_content_hash(&entry.fn_content_hash);
    }
    enc.put_u32(req.dst_fns.len() as u32);
    for entry in &req.dst_fns {
        enc.put_fn_id(&entry.fn_id);
        enc.put_fn_content_hash(&entry.fn_content_hash);
    }
    enc.put_bool(req.dry_run);
    Ok(())
}

fn get_transfer_claims_request(dec: &mut Decoder<'_>) -> Result<TransferClaimsRequest, WireError> {
    let src_slice_sha256 = SliceSha256::from_bytes(dec.fixed::<32>()?);
    let dst_slice_sha256 = SliceSha256::from_bytes(dec.fixed::<32>()?);
    let src_n = get_count(dec, MAX_TRANSFER_FNS)?;
    let mut src_fns = Vec::with_capacity(src_n);
    for _ in 0..src_n {
        src_fns.push(TransferFnEntry {
            fn_id: dec.fn_id()?,
            fn_content_hash: dec.fn_content_hash()?,
        });
    }
    let dst_n = get_count(dec, MAX_TRANSFER_FNS)?;
    let mut dst_fns = Vec::with_capacity(dst_n);
    for _ in 0..dst_n {
        dst_fns.push(TransferFnEntry {
            fn_id: dec.fn_id()?,
            fn_content_hash: dec.fn_content_hash()?,
        });
    }
    let dry_run = dec.bool()?;
    let req = TransferClaimsRequest {
        src_slice_sha256,
        dst_slice_sha256,
        src_fns,
        dst_fns,
        dry_run,
    };
    req.validate()?;
    Ok(req)
}

fn put_transfer_claims_response(enc: &mut Encoder, resp: &TransferClaimsResponse) {
    enc.put_raw(resp.src_slice_sha256.as_bytes());
    enc.put_raw(resp.dst_slice_sha256.as_bytes());
    enc.put_u64(resp.claims_seq);
    enc.put_bool(resp.dry_run);
    enc.put_u32(resp.matched_fns);
    enc.put_u32(resp.transferred_claims);
    enc.put_u32(resp.downgraded_from_verified);
    enc.put_u32(resp.downgraded_from_human);
    enc.put_u32(resp.skipped_ambiguous);
    enc.put_u32(resp.skipped_unmatched);
    enc.put_u32(resp.skipped_existing);
    enc.put_u32(resp.skipped_refuted);
    enc.put_u32(resp.skipped_invalid_hash);
}

fn get_transfer_claims_response(
    dec: &mut Decoder<'_>,
) -> Result<TransferClaimsResponse, WireError> {
    Ok(TransferClaimsResponse {
        src_slice_sha256: SliceSha256::from_bytes(dec.fixed::<32>()?),
        dst_slice_sha256: SliceSha256::from_bytes(dec.fixed::<32>()?),
        claims_seq: dec.u64()?,
        dry_run: dec.bool()?,
        matched_fns: dec.u32()?,
        transferred_claims: dec.u32()?,
        downgraded_from_verified: dec.u32()?,
        downgraded_from_human: dec.u32()?,
        skipped_ambiguous: dec.u32()?,
        skipped_unmatched: dec.u32()?,
        skipped_existing: dec.u32()?,
        skipped_refuted: dec.u32()?,
        skipped_invalid_hash: dec.u32()?,
    })
}

impl WireCodec for TransferClaimsRequest {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        put_transfer_claims_request(enc, self)
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        get_transfer_claims_request(dec)
    }
}

impl WireCodec for TransferClaimsResponse {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        put_transfer_claims_response(enc, self);
        Ok(())
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        get_transfer_claims_response(dec)
    }
}

impl WireCodec for TransferClaimsDaemonResponse {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        match self {
            Self::Unsupported { reasons } => {
                DaemonResponse::Unsupported {
                    reasons: reasons.clone(),
                }
                .encode_body(enc)?;
            }
            Self::Error(err) => DaemonResponse::Error(*err).encode_body(enc)?,
            Self::TransferCompleted(resp) => {
                enc.put_u8(6);
                put_transfer_claims_response(enc, resp);
            }
        }
        Ok(())
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.u8()? {
            3 => {
                let count = get_count(dec, MAX_DEGRADED_REASONS)?;
                let mut reasons = Vec::with_capacity(count);
                for _ in 0..count {
                    reasons.push(DegradedReason::from_u8(dec.u8()?).ok_or(WireError::InvalidEnum)?);
                }
                Ok(Self::Unsupported { reasons })
            }
            4 => Ok(Self::Error(dec.typed_error()?)),
            6 => Ok(Self::TransferCompleted(get_transfer_claims_response(dec)?)),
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
            DaemonRequest::ViewDeep {
                slice_sha256: ws,
                entry_va: 0x401000,
                wait: true,
                timeout_secs: 120,
            },
            DaemonRequest::Preanalyze {
                slice_sha256: ws,
                wait: false,
                timeout_secs: 0,
            },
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
                fns: vec![
                    FnRecord {
                        entry_va: 0x401000,
                        size: 64,
                        is_lib: false,
                        lib_safe_token: None,
                        fn_content_hash: fn_hash,
                        block_count: 4,
                        sym: None,
                        sym_safe_token: None,
                        flags: 0,
                    },
                    FnRecord {
                        entry_va: 0x401040,
                        size: 32,
                        is_lib: true,
                        lib_safe_token: lookup_safe_token("strlen"),
                        fn_content_hash: fn_hash,
                        block_count: 2,
                        sym: Some(Handle::from_raw_bytes(
                            HandleKind::Sym,
                            HandleLoc::FileOff(0x3100),
                            b"strlen",
                        )),
                        sym_safe_token: lookup_safe_token("strlen"),
                        flags: FN_FLAG_LOOP | FN_FLAG_CRYPTO_ISA | FN_FLAG_RODATA_REF,
                    },
                ],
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
                imps: vec![
                    ImpRecord {
                        handle: Handle::from_raw_bytes(
                            HandleKind::Sym,
                            HandleLoc::Va(0x404000),
                            b"malloc",
                        ),
                        va: 0x404000,
                        safe_token: lookup_safe_token("malloc"),
                        stub_va: Some(0x401200),
                        file_off: 0x3000,
                        byte_len: 6,
                    },
                    ImpRecord {
                        handle: Handle::from_raw_bytes(
                            HandleKind::Sym,
                            HandleLoc::Va(0x404008),
                            b"not_allowlisted",
                        ),
                        va: 0x404008,
                        safe_token: None,
                        stub_va: None,
                        file_off: 0x3007,
                        byte_len: 15,
                    },
                ],
                syms: vec![
                    SymRecord {
                        handle: Handle::from_raw_bytes(
                            HandleKind::Sym,
                            HandleLoc::FileOff(0x3100),
                            b"strlen",
                        ),
                        va: Some(0x401040),
                        file_off: 0x3100,
                        byte_len: 6,
                        safe_token: lookup_safe_token("strlen"),
                    },
                    SymRecord {
                        handle: Handle::from_raw_bytes(
                            HandleKind::Sym,
                            HandleLoc::FileOff(0x3107),
                            b"internal_helper",
                        ),
                        va: None,
                        file_off: 0x3107,
                        byte_len: 15,
                        safe_token: None,
                    },
                ],
                asm_streams: vec![FnTokenStream {
                    entry_va: 0x401000,
                    tokens: tokens.clone(),
                }],
                fn_imms: Vec::new(),
                fn_algos: Vec::new(),
                fn_profiles: Vec::new(),
                fn_bounds: Vec::new(),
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
                assumptions: vec![
                    AssumptionCode::BoundedCorpus,
                    AssumptionCode::NoFloatingPoint,
                ],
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

#[cfg(test)]
mod zone3_trace_tests {
    use super::*;

    fn roundtrip<T: WireCodec + PartialEq + fmt::Debug>(msg: &T) -> Vec<u8> {
        let bytes = msg.encode_frame().unwrap();
        let decoded = T::decode_frame(&bytes, MAX_FRAME_LEN).unwrap();
        assert_eq!(&decoded, msg);
        for cut in [0, 3, 4, bytes.len() - 1] {
            assert!(T::decode_frame(&bytes[..cut], MAX_FRAME_LEN).is_err());
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(
            T::decode_frame(&extra, MAX_FRAME_LEN).unwrap_err(),
            WireError::TrailingBytes
        );
        bytes
    }

    fn reencode_body<T: WireCodec>(msg: &T, patch: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut enc = Encoder::new();
        msg.encode_body(&mut enc).unwrap();
        let mut body = enc.into_bytes();
        patch(&mut body);
        let mut frame = (body.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(&body);
        frame
    }

    fn script() -> TraceScript {
        TraceScript {
            stop_on_entry: true,
            breakpoints: vec![
                TraceBreakpoint { va: 0x401000 },
                TraceBreakpoint { va: 0x401200 },
            ],
            max_stops: 8,
            max_wall_ms: 5_000,
            mem_probes: vec![TraceMemProbe {
                va: 0x601000,
                len: 16,
            }],
            max_reg_snapshots: 4,
        }
    }

    fn summary() -> TraceSummary {
        let mut s = TraceSummary::new(TraceBackendKind::Firecracker, TraceEndReason::Exited);
        s.exit_code = Some(-3);
        s.wall_ms = 1234;
        s.stops.push(TraceStopEvent {
            reason: TraceStopReason::Breakpoint,
            thread_id: 1,
            pc: 0x5555_5555_5000,
            va: Some(0x401000),
            regs: vec![TraceRegister {
                reg: crate::token::lookup_register("rip").unwrap(),
                value: 0x5555_5555_5000,
            }],
            frames: vec![0x5555_5555_5000, 0x5555_5555_6000],
            mem: vec![TraceMemRead {
                va: 0x601000,
                bytes: vec![0xde, 0xad, 0xbe, 0xef],
            }],
        });
        s.outputs.push(TraceBlobRef {
            stream: TraceOutputStream::Stdout,
            sha256: Sha256::digest(b"hello"),
            len: 5,
            truncated: false,
        });
        s
    }

    #[test]
    fn run_trace_request_and_response_roundtrip() {
        let ws = SliceSha256::digest(b"slice");
        let req = DaemonRequest::RunTrace(Zone3TraceRequest {
            slice_sha256: ws,
            backend: TraceBackendKind::Auto,
            script: script(),
            wait: true,
        });
        let bytes = roundtrip(&req);
        // New tag 8 does not collide with any Wave 1 DaemonRequest tag (1..=7).
        assert_eq!(bytes[4], 8);

        let resp = RunTraceResponse::TraceCompleted(Zone3TraceResponse {
            slice_sha256: ws,
            summary: summary(),
        });
        let bytes = roundtrip(&resp);
        assert_eq!(bytes[4], 5);
        roundtrip(&RunTraceResponse::Unsupported {
            reasons: vec![DegradedReason::ProcessJailed],
        });
        roundtrip(&RunTraceResponse::Error(TypedError::new(
            ErrorCode::Unsupported,
            3,
        )));
        roundtrip(&summary());
    }

    #[test]
    fn run_trace_response_shares_unsupported_and_error_tags_with_daemon_response() {
        for (generic, trace) in [
            (
                DaemonResponse::Unsupported {
                    reasons: vec![DegradedReason::PacIgnored],
                },
                RunTraceResponse::Unsupported {
                    reasons: vec![DegradedReason::PacIgnored],
                },
            ),
            (
                DaemonResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 0)),
                RunTraceResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 0)),
            ),
        ] {
            let a = generic.encode_frame().unwrap();
            assert_eq!(a, trace.encode_frame().unwrap());
            assert_eq!(
                RunTraceResponse::decode_frame(&a, MAX_FRAME_LEN).unwrap(),
                trace
            );
            assert_eq!(RunTraceResponse::from(generic), trace);
        }
        // Job replies never decode as a trace reply.
        let jid = JobId::from_parts(1_765_000_000_000, [1; 10]).unwrap();
        let job = DaemonResponse::JobAccepted {
            job_id: jid,
            coalesced: false,
        }
        .encode_frame()
        .unwrap();
        assert_eq!(
            RunTraceResponse::decode_frame(&job, MAX_FRAME_LEN).unwrap_err(),
            WireError::UnknownTag(1)
        );
        // The trace reply tag is unknown to Wave 1 decoders of DaemonResponse.
        let done = RunTraceResponse::TraceCompleted(Zone3TraceResponse {
            slice_sha256: SliceSha256::digest(b"s"),
            summary: summary(),
        })
        .encode_frame()
        .unwrap();
        assert_eq!(
            DaemonResponse::decode_frame(&done, MAX_FRAME_LEN).unwrap_err(),
            WireError::UnknownTag(5)
        );
    }

    #[test]
    fn inv_3_1_summary_never_carries_verified_or_other_zone() {
        let good = summary();
        // max_tier is the second-to-last byte, evidence_zone the last byte.
        for (tier_byte, zone_byte) in [
            (ClaimTier::Verified.as_u8(), 3u8),
            (ClaimTier::Human.as_u8(), 3),
            (SubmittableClaimTier::Guess.as_u8(), 3),
            (0, 3),
            (SubmittableClaimTier::Evidenced.as_u8(), 2),
            (SubmittableClaimTier::Evidenced.as_u8(), 1),
        ] {
            let frame = reencode_body(&good, |b| {
                let n = b.len();
                b[n - 2] = tier_byte;
                b[n - 1] = zone_byte;
            });
            assert!(
                TraceSummary::decode_frame(&frame, MAX_FRAME_LEN).is_err(),
                "tier={tier_byte} zone={zone_byte} must be rejected"
            );
        }
        let mut bad = good.clone();
        bad.max_tier = SubmittableClaimTier::Guess;
        assert_eq!(bad.encode_frame().unwrap_err(), WireError::InvalidField);
        let mut bad = good.clone();
        bad.evidence_zone = 2;
        assert_eq!(bad.encode_frame().unwrap_err(), WireError::InvalidField);
        let mut bad = good;
        bad.backend = TraceBackendKind::Auto;
        assert_eq!(bad.encode_frame().unwrap_err(), WireError::InvalidField);
    }

    #[test]
    fn trace_script_caps_are_enforced_on_both_sides() {
        let mut s = script();
        assert!(s.validate().is_ok());
        s.max_stops = MAX_TRACE_STOPS + 1;
        assert!(s.validate().is_err());
        let mut s = script();
        s.max_wall_ms = 0;
        assert!(s.validate().is_err());
        let mut s = script();
        s.breakpoints.push(TraceBreakpoint { va: 0x401000 });
        assert_eq!(s.validate().unwrap_err(), WireError::InvalidField);
        let mut s = script();
        s.mem_probes[0].len = MAX_TRACE_MEM_PROBE_LEN + 1;
        assert!(s.validate().is_err());
        let mut s = script();
        s.mem_probes[0] = TraceMemProbe {
            va: u64::MAX,
            len: 2,
        };
        assert!(s.validate().is_err());
        let mut s = script();
        s.breakpoints = (0..=MAX_TRACE_BREAKPOINTS as u64)
            .map(|i| TraceBreakpoint { va: 0x1000 + i })
            .collect();
        assert_eq!(s.validate().unwrap_err(), WireError::SizeLimitExceeded);
        let s = TraceScript {
            stop_on_entry: false,
            ..TraceScript::default()
        };
        assert!(
            s.validate().is_err(),
            "a script that can never stop is rejected"
        );

        // A hostile frame with a breakpoint count above the cap is rejected before allocation.
        let req = Zone3TraceRequest {
            slice_sha256: SliceSha256::digest(b"x"),
            backend: TraceBackendKind::Lume,
            script: script(),
            wait: false,
        };
        let frame = reencode_body(&req, |b| {
            // slice(32) + backend(1) + stop_on_entry(1) => breakpoint count at offset 34.
            b[34..38].copy_from_slice(&u32::MAX.to_le_bytes());
        });
        assert_eq!(
            Zone3TraceRequest::decode_frame(&frame, MAX_FRAME_LEN).unwrap_err(),
            WireError::SizeLimitExceeded
        );
        let frame = reencode_body(&req, |b| b[32] = 9);
        assert_eq!(
            Zone3TraceRequest::decode_frame(&frame, MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidEnum
        );
    }

    #[test]
    fn summary_rejects_unknown_register_index_and_duplicate_streams() {
        let mut s = summary();
        s.stops[0].regs[0].reg = u16::MAX;
        assert_eq!(s.validate().unwrap_err(), WireError::InvalidToken);
        let mut s = summary();
        s.outputs.push(s.outputs[0]);
        assert_eq!(s.validate().unwrap_err(), WireError::InvalidField);
    }

    #[test]
    fn blob_ref_handle_is_canonical_and_hash_only() {
        let b = TraceBlobRef {
            stream: TraceOutputStream::Stderr,
            sha256: Sha256::digest(b"abc"),
            len: 3,
            truncated: false,
        };
        let h = b.handle().to_string();
        assert_eq!(h, "str@fo:0x0#ba7816bf8f01");
        assert!(crate::handle::is_valid_handle_str(&h));
    }

    #[test]
    fn backend_kind_parses_closed_names() {
        assert_eq!(TraceBackendKind::ALL.len(), 8);
        for (i, k) in TraceBackendKind::ALL.into_iter().enumerate() {
            assert_eq!(k.as_u8() as usize, i + 1);
            assert_eq!(k.as_str().parse::<TraceBackendKind>().unwrap(), k);
            assert_eq!(TraceBackendKind::from_u8(k.as_u8()), Some(k));
            assert_eq!(k.to_string(), k.as_str());
            assert_eq!(k.is_concrete(), k != TraceBackendKind::Auto);
        }
        let names: Vec<_> = TraceBackendKind::ALL[4..]
            .iter()
            .map(|k| k.as_str())
            .collect();
        assert_eq!(
            names,
            ["vphone", "ios-device", "android-emu", "android-device"]
        );
        assert!("gdb".parse::<TraceBackendKind>().is_err());
        assert!("android-emulator".parse::<TraceBackendKind>().is_err());
        assert!(TraceBackendKind::from_u8(0).is_none());
        assert!(TraceBackendKind::from_u8(9).is_none());
    }

    #[test]
    fn every_backend_kind_roundtrips_on_the_wire() {
        let ws = SliceSha256::digest(b"slice");
        for backend in TraceBackendKind::ALL {
            roundtrip(&DaemonRequest::RunTrace(Zone3TraceRequest {
                slice_sha256: ws,
                backend,
                script: script(),
                wait: false,
            }));
            if backend.is_concrete() {
                let mut s = summary();
                s.backend = backend;
                roundtrip(&s);
                roundtrip(&RunTraceResponse::TraceCompleted(Zone3TraceResponse {
                    slice_sha256: ws,
                    summary: s,
                }));
            }
        }

        // Unknown backend byte 9 is rejected. Request body: tag(1) + slice(32) + backend.
        let req = DaemonRequest::RunTrace(Zone3TraceRequest {
            slice_sha256: ws,
            backend: TraceBackendKind::AndroidDevice,
            script: script(),
            wait: false,
        });
        let frame = reencode_body(&req, |b| {
            assert_eq!(b[33], TraceBackendKind::AndroidDevice.as_u8());
            b[33] = 9;
        });
        assert_eq!(
            DaemonRequest::decode_frame(&frame, MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidEnum
        );
    }
}

#[cfg(test)]
mod transfer_wire_tests {
    use super::*;

    fn roundtrip<T: WireCodec + PartialEq + fmt::Debug>(msg: &T) -> Vec<u8> {
        let bytes = msg.encode_frame().unwrap();
        let decoded = T::decode_frame(&bytes, MAX_FRAME_LEN).unwrap();
        assert_eq!(&decoded, msg);
        for cut in [0, 3, 4, bytes.len() - 1] {
            assert!(T::decode_frame(&bytes[..cut], MAX_FRAME_LEN).is_err());
        }
        let mut extra = bytes.clone();
        extra.push(0x42);
        assert_eq!(
            T::decode_frame(&extra, MAX_FRAME_LEN).unwrap_err(),
            WireError::TrailingBytes
        );
        bytes
    }

    #[test]
    fn transfer_claims_wire_roundtrips_and_non_breaking_tags() {
        let src = SliceSha256::digest(b"src-slice");
        let dst = SliceSha256::digest(b"dst-slice");
        let h1 = FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::digest(b"fn-body-1"),
        };

        // DaemonRequest::TransferClaims uses non-breaking tag 9.
        let daemon_req = DaemonRequest::TransferClaims {
            src_slice_sha256: src,
            dst_slice_sha256: dst,
            dry_run: true,
        };
        let dbytes = roundtrip(&daemon_req);
        assert_eq!(dbytes[4], 9);

        // TrustRequest::TransferClaims uses non-breaking tag 5.
        let trust_req = TrustRequest::TransferClaims(Box::new(TransferClaimsRequest {
            src_slice_sha256: src,
            dst_slice_sha256: dst,
            src_fns: vec![TransferFnEntry {
                fn_id: FnId {
                    binary_sha256: BinarySha256::digest(b"src-bin"),
                    slice_id: SliceId::Thin,
                    entry_va: 0x401000,
                },
                fn_content_hash: h1,
            }],
            dst_fns: vec![TransferFnEntry {
                fn_id: FnId {
                    binary_sha256: BinarySha256::digest(b"dst-bin"),
                    slice_id: SliceId::MachO {
                        cputype: 0x0100_000c,
                        cpusubtype: 0,
                    },
                    entry_va: 0x0001_0000_4000,
                },
                fn_content_hash: h1,
            }],
            dry_run: false,
        }));
        let tbytes = roundtrip(&trust_req);
        assert_eq!(tbytes[4], 5);

        let summary = TransferClaimsResponse {
            src_slice_sha256: src,
            dst_slice_sha256: dst,
            claims_seq: 42,
            dry_run: false,
            matched_fns: 3,
            transferred_claims: 5,
            downgraded_from_verified: 1,
            downgraded_from_human: 2,
            skipped_ambiguous: 2,
            skipped_unmatched: 4,
            skipped_existing: 1,
            skipped_refuted: 1,
            skipped_invalid_hash: 0,
        };

        // TrustResponse::TransferCompleted uses non-breaking tag 6.
        let trust_resp = TrustResponse::TransferCompleted(summary);
        let trbytes = roundtrip(&trust_resp);
        assert_eq!(trbytes[4], 6);

        // TransferClaimsDaemonResponse uses tag 6 and shares tags 3/4 with DaemonResponse.
        let daemon_resp = TransferClaimsDaemonResponse::TransferCompleted(summary);
        let drbytes = roundtrip(&daemon_resp);
        assert_eq!(drbytes[4], 6);
        assert_eq!(
            DaemonResponse::decode_frame(&drbytes, MAX_FRAME_LEN).unwrap_err(),
            WireError::UnknownTag(6)
        );
        assert_eq!(
            RunTraceResponse::decode_frame(&drbytes, MAX_FRAME_LEN).unwrap_err(),
            WireError::UnknownTag(6)
        );

        for (generic, transfer) in [
            (
                DaemonResponse::Unsupported {
                    reasons: vec![DegradedReason::ProcessJailed],
                },
                TransferClaimsDaemonResponse::Unsupported {
                    reasons: vec![DegradedReason::ProcessJailed],
                },
            ),
            (
                DaemonResponse::Error(TypedError::new(ErrorCode::NotFound, 7)),
                TransferClaimsDaemonResponse::Error(TypedError::new(ErrorCode::NotFound, 7)),
            ),
        ] {
            let a = generic.encode_frame().unwrap();
            assert_eq!(a, transfer.encode_frame().unwrap());
            assert_eq!(
                TransferClaimsDaemonResponse::decode_frame(&a, MAX_FRAME_LEN).unwrap(),
                transfer
            );
            assert_eq!(TransferClaimsDaemonResponse::from(generic), transfer);
        }
    }
}

#[cfg(test)]
mod mobile_container_tests {
    use super::*;

    fn roundtrip<T: WireCodec + PartialEq + fmt::Debug>(msg: &T) -> Vec<u8> {
        let bytes = msg.encode_frame().unwrap();
        let decoded = T::decode_frame(&bytes, MAX_FRAME_LEN).unwrap();
        assert_eq!(&decoded, msg);
        for cut in [0, 3, 4, bytes.len() - 1] {
            assert!(T::decode_frame(&bytes[..cut], MAX_FRAME_LEN).is_err());
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(
            T::decode_frame(&extra, MAX_FRAME_LEN).unwrap_err(),
            WireError::TrailingBytes
        );
        bytes
    }

    /// Build a frame from a raw body, bypassing encoder-side validation.
    fn frame(body: &[u8]) -> Vec<u8> {
        let mut f = (body.len() as u32).to_le_bytes().to_vec();
        f.extend_from_slice(body);
        f
    }

    /// Encode with `patch` applied to the in-memory value only after a valid encode,
    /// so the decoder sees bytes the encoder would refuse to produce.
    fn forged_facts_frame(
        facts: &MobileContainerFacts,
        patch: impl FnOnce(&mut Vec<u8>),
    ) -> Vec<u8> {
        let mut enc = Encoder::new();
        WorkerResponse::MobileContainerResult(Box::new(facts.clone()))
            .encode_body(&mut enc)
            .unwrap();
        let mut body = enc.into_bytes();
        patch(&mut body);
        frame(&body)
    }

    fn slice(entry_index: u32, format: TargetFormatIsa, is_primary: bool) -> EmbeddedSliceMeta {
        EmbeddedSliceMeta {
            entry_index,
            name_handle: Handle::from_raw_bytes(
                HandleKind::Str,
                HandleLoc::FileOff(u64::from(entry_index) * 0x40),
                b"lib/arm64-v8a/libnative.so",
            ),
            format,
            uncompressed_size: 0x1_0000,
            sha256: Sha256::digest(&entry_index.to_le_bytes()),
            is_primary,
            basename_sha256: Sha256::digest(b"libnative.so"),
        }
    }

    fn apk_facts() -> MobileContainerFacts {
        MobileContainerFacts {
            kind: ContainerKind::Apk,
            entry_count: 12,
            badpack_flags: 0b101,
            signing_scheme_mask: 0b110,
            dex_count: 2,
            dex_class_count: 1500,
            dex_method_count: 12_000,
            axml_permission_count: 7,
            axml_component_count: 9,
            arsc_entry_count: 340,
            info_plist_present: false,
            entitlements_count: 0,
            objc_class_count: 0,
            objc_method_count: 0,
            swift_type_count: 0,
            code_sig_flags: 0,
            fact_handles: vec![
                Handle::from_raw_bytes(HandleKind::Str, HandleLoc::FileOff(0x10), b"perm"),
                Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::ConstPool(4), b"Lcom/a;"),
            ],
            embedded_slices: vec![
                slice(3, TargetFormatIsa::ElfAarch64, true),
                slice(5, TargetFormatIsa::ElfX86_64, false),
                slice(6, TargetFormatIsa::Other, false),
            ],
            package_name_sha256: Some(Sha256::digest(b"com.example.demo")),
        }
    }

    fn ipa_facts() -> MobileContainerFacts {
        MobileContainerFacts {
            kind: ContainerKind::Ipa,
            entry_count: 40,
            badpack_flags: 0,
            signing_scheme_mask: 0,
            dex_count: 0,
            dex_class_count: 0,
            dex_method_count: 0,
            axml_permission_count: 0,
            axml_component_count: 0,
            arsc_entry_count: 0,
            info_plist_present: true,
            entitlements_count: 4,
            objc_class_count: 210,
            objc_method_count: 3100,
            swift_type_count: 88,
            code_sig_flags: 0x2_0000,
            fact_handles: Vec::new(),
            embedded_slices: vec![
                slice(1, TargetFormatIsa::MachoArm64, true),
                slice(39, TargetFormatIsa::MachoArm64e, false),
            ],
            package_name_sha256: None,
        }
    }

    /// Body offset of the `fact_handles` count: tag(1) + kind(1) + 9*u32 + bool(1) + 5*u32.
    const FACT_HANDLES_COUNT_OFF: usize = 1 + 1 + 9 * 4 + 1 + 5 * 4;

    #[test]
    fn container_kind_is_closed() {
        for (i, k) in ContainerKind::ALL.into_iter().enumerate() {
            assert_eq!(k.as_u8() as usize, i + 1);
            assert_eq!(ContainerKind::from_u8(k.as_u8()), Some(k));
            assert_eq!(k.to_string(), k.as_str());
        }
        assert_eq!(ContainerKind::from_u8(0), None);
        assert_eq!(ContainerKind::from_u8(3), None);
    }

    #[test]
    fn fairplay_error_code_is_closed() {
        assert_eq!(ErrorCode::FairplayEncrypted.as_u16(), 20);
        assert_eq!(ErrorCode::from_u16(20), Some(ErrorCode::FairplayEncrypted));
        assert_eq!(
            ErrorCode::FairplayEncrypted.as_str(),
            "E_FAIRPLAY_ENCRYPTED"
        );
        assert_eq!(ErrorCode::from_u16(21), None);
        for v in 1..=20u16 {
            let c = ErrorCode::from_u16(v).unwrap();
            assert_eq!(c.as_u16(), v);
        }
        let err = TypedError::new(ErrorCode::FairplayEncrypted, 1);
        roundtrip(&WorkerResponse::Error(err));
        roundtrip(&DaemonResponse::Error(err));
    }

    #[test]
    fn mobile_worker_requests_roundtrip() {
        let bin = BinarySha256::digest(b"app.apk");
        let cases = [
            (
                7u8,
                WorkerRequest::InspectApk {
                    binary_sha256: bin,
                    file_size: 1 << 20,
                },
            ),
            (
                8,
                WorkerRequest::InspectIpa {
                    binary_sha256: bin,
                    file_size: 1 << 21,
                },
            ),
            (
                9,
                WorkerRequest::ExtractContainerSlice {
                    kind: ContainerKind::Apk,
                    entry_index: 3,
                    offset: 0,
                    max_len: 1,
                },
            ),
            (
                9,
                WorkerRequest::ExtractContainerSlice {
                    kind: ContainerKind::Ipa,
                    entry_index: 39,
                    offset: 8 << 20,
                    max_len: MAX_SLICE_CHUNK_BYTES as u32,
                },
            ),
        ];
        for (tag, req) in &cases {
            let bytes = roundtrip(req);
            assert_eq!(bytes[4], *tag);
        }
    }

    #[test]
    fn extract_container_slice_rejects_bad_max_len_and_kind() {
        for max_len in [0u32, MAX_SLICE_CHUNK_BYTES as u32 + 1, u32::MAX] {
            let req = WorkerRequest::ExtractContainerSlice {
                kind: ContainerKind::Apk,
                entry_index: 0,
                offset: 0,
                max_len,
            };
            assert_eq!(req.encode_frame().unwrap_err(), WireError::InvalidField);

            // body: tag(1) + kind(1) + entry_index(4) + offset(8) + max_len(4)
            let mut body = vec![9u8, ContainerKind::Apk.as_u8()];
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(&0u64.to_le_bytes());
            body.extend_from_slice(&max_len.to_le_bytes());
            assert_eq!(
                WorkerRequest::decode_frame(&frame(&body), MAX_FRAME_LEN).unwrap_err(),
                WireError::InvalidField
            );
        }

        let mut body = vec![9u8, 3];
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            WorkerRequest::decode_frame(&frame(&body), MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidEnum
        );

        assert_eq!(
            WorkerRequest::decode_frame(&frame(&[13]), MAX_FRAME_LEN).unwrap_err(),
            WireError::UnknownTag(13)
        );
    }

    #[test]
    fn mobile_worker_responses_roundtrip() {
        let bytes = roundtrip(&WorkerResponse::ZipContainerDetected);
        assert_eq!(&bytes, &[1, 0, 0, 0, 7]);

        for facts in [apk_facts(), ipa_facts()] {
            let bytes = roundtrip(&WorkerResponse::MobileContainerResult(Box::new(
                facts.clone(),
            )));
            assert_eq!(bytes[4], 8);
            // The package hash is the trailing field: presence tag plus 32 raw bytes.
            match facts.package_name_sha256 {
                Some(h) => {
                    assert_eq!(bytes[bytes.len() - 33], 1);
                    assert_eq!(&bytes[bytes.len() - 32..], h.as_bytes());
                }
                None => assert_eq!(bytes[bytes.len() - 1], 0),
            }
            // Each slice carries its basename hash as 32 raw bytes, never the name.
            for s in &facts.embedded_slices {
                let h = s.basename_sha256.as_bytes();
                assert!(bytes.windows(32).any(|w| w == h));
            }
            assert!(!bytes.windows(12).any(|w| w == b"libnative.so"));
            assert!(!bytes.windows(16).any(|w| w == b"com.example.demo"));
        }

        let mut full = apk_facts();
        full.entry_count = u32::MAX;
        full.fact_handles = (0..MAX_MOBILE_FACT_HANDLES as u64)
            .map(|i| Handle::from_raw_bytes(HandleKind::Str, HandleLoc::FileOff(i), b"h"))
            .collect();
        full.embedded_slices = (0..MAX_SLICES_PER_BINARY as u32)
            .map(|i| slice(i, TargetFormatIsa::ElfAarch64, i == 0))
            .collect();
        roundtrip(&WorkerResponse::MobileContainerResult(Box::new(full)));

        for chunk in [
            WorkerResponse::SliceChunk {
                bytes: vec![0x7f, b'E', b'L', b'F'],
                eof: false,
            },
            WorkerResponse::SliceChunk {
                bytes: Vec::new(),
                eof: true,
            },
            WorkerResponse::SliceChunk {
                bytes: vec![0xab; MAX_SLICE_CHUNK_BYTES],
                eof: true,
            },
        ] {
            let bytes = roundtrip(&chunk);
            assert_eq!(bytes[4], 9);
        }
    }

    #[test]
    fn mobile_container_result_enforces_caps_and_rules_on_encode() {
        let mut too_many_handles = apk_facts();
        too_many_handles.fact_handles =
            vec![too_many_handles.fact_handles[0]; MAX_MOBILE_FACT_HANDLES + 1];
        let mut too_many_slices = apk_facts();
        too_many_slices.entry_count = u32::MAX;
        too_many_slices.embedded_slices = (0..=MAX_SLICES_PER_BINARY as u32)
            .map(|i| slice(i, TargetFormatIsa::ElfAarch64, false))
            .collect();
        for facts in [too_many_handles, too_many_slices] {
            assert_eq!(
                WorkerResponse::MobileContainerResult(Box::new(facts))
                    .encode_frame()
                    .unwrap_err(),
                WireError::SizeLimitExceeded
            );
        }

        let mut sym_name = apk_facts();
        sym_name.embedded_slices[0].name_handle.kind = HandleKind::Sym;
        let mut nested_container = apk_facts();
        nested_container.embedded_slices[1].format = TargetFormatIsa::AndroidApk;
        let mut nested_ipa = ipa_facts();
        nested_ipa.embedded_slices[1].format = TargetFormatIsa::IosIpa;
        let mut index_out_of_range = apk_facts();
        index_out_of_range.embedded_slices[2].entry_index = index_out_of_range.entry_count;
        let mut duplicate_index = apk_facts();
        duplicate_index.embedded_slices[1].entry_index = 3;
        let mut unsorted = apk_facts();
        unsorted.embedded_slices.swap(0, 1);
        let mut two_primaries = apk_facts();
        two_primaries.embedded_slices[2].is_primary = true;
        for facts in [
            sym_name,
            nested_container,
            nested_ipa,
            index_out_of_range,
            duplicate_index,
            unsorted,
            two_primaries,
        ] {
            assert_eq!(
                WorkerResponse::MobileContainerResult(Box::new(facts))
                    .encode_frame()
                    .unwrap_err(),
                WireError::InvalidField
            );
        }
    }

    #[test]
    fn mobile_container_result_carries_32_bit_native_slices() {
        let mut facts = apk_facts();
        facts.embedded_slices = vec![
            slice(3, TargetFormatIsa::ElfAarch64, true),
            slice(4, TargetFormatIsa::ElfArm32, false),
            slice(5, TargetFormatIsa::ElfX86_64, false),
            slice(7, TargetFormatIsa::ElfX86, false),
            slice(9, TargetFormatIsa::ElfRiscv64, false),
        ];
        roundtrip(&WorkerResponse::MobileContainerResult(Box::new(facts)));
    }

    #[test]
    fn mobile_container_result_rejects_forged_bytes_on_decode() {
        let base = apk_facts();

        // Unknown container kind.
        let f = forged_facts_frame(&base, |b| b[1] = 3);
        assert_eq!(
            WorkerResponse::decode_frame(&f, MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidEnum
        );

        // Non-canonical bool for info_plist_present.
        let f = forged_facts_frame(&base, |b| b[1 + 1 + 9 * 4] = 2);
        assert!(WorkerResponse::decode_frame(&f, MAX_FRAME_LEN).is_err());

        // fact_handles count above the cap is rejected before reading handles.
        let f = forged_facts_frame(&base, |b| {
            let off = FACT_HANDLES_COUNT_OFF;
            assert_eq!(&b[off..off + 4], &2u32.to_le_bytes());
            b[off..off + 4].copy_from_slice(&(MAX_MOBILE_FACT_HANDLES as u32 + 1).to_le_bytes());
        });
        assert_eq!(
            WorkerResponse::decode_frame(&f, MAX_FRAME_LEN).unwrap_err(),
            WireError::SizeLimitExceeded
        );

        // embedded_slices count above the cap. Locate it right after the encoded handles.
        let mut no_handles = base.clone();
        no_handles.fact_handles.clear();
        let slices_off = FACT_HANDLES_COUNT_OFF + 4;
        let f = forged_facts_frame(&no_handles, |b| {
            assert_eq!(&b[slices_off..slices_off + 4], &3u32.to_le_bytes());
            b[slices_off..slices_off + 4]
                .copy_from_slice(&(MAX_SLICES_PER_BINARY as u32 + 1).to_le_bytes());
        });
        assert_eq!(
            WorkerResponse::decode_frame(&f, MAX_FRAME_LEN).unwrap_err(),
            WireError::SizeLimitExceeded
        );

        // First embedded slice: entry_index(4) + handle(kind 1 + loc tag 1 + u64 8 + hash 6)
        // then format(1), size(8), sha256(32), is_primary(1), basename_sha256(32).
        let first = slices_off + 4;
        let format_off = first + 4 + 16;
        let primary_off = format_off + 1 + 8 + 32;

        // Unknown target format byte (first code past `TargetFormatIsa::ElfMips`).
        let f = forged_facts_frame(&no_handles, |b| {
            assert_eq!(b[format_off], TargetFormatIsa::ElfAarch64.as_u8());
            b[format_off] = 16;
        });
        assert_eq!(
            WorkerResponse::decode_frame(&f, MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidEnum
        );

        // Container format inside a container.
        let f = forged_facts_frame(&no_handles, |b| {
            b[format_off] = TargetFormatIsa::IosIpa.as_u8();
        });
        assert_eq!(
            WorkerResponse::decode_frame(&f, MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidField
        );

        // Name handle forged as a symbol handle.
        let f = forged_facts_frame(&no_handles, |b| {
            assert_eq!(b[first + 4], HandleKind::Str.as_u8());
            b[first + 4] = HandleKind::Sym.as_u8();
        });
        assert_eq!(
            WorkerResponse::decode_frame(&f, MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidField
        );

        // Second primary slice (slice 0 is already primary; flip slice 1).
        let stride = 4 + 16 + 1 + 8 + 32 + 1 + 32;
        let f = forged_facts_frame(&no_handles, |b| {
            assert_eq!(b[primary_off], 1);
            assert_eq!(b[primary_off + stride], 0);
            b[primary_off + stride] = 1;
        });
        assert_eq!(
            WorkerResponse::decode_frame(&f, MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidField
        );

        // entry_index out of range.
        let f = forged_facts_frame(&no_handles, |b| {
            b[first..first + 4].copy_from_slice(&base.entry_count.to_le_bytes());
        });
        assert_eq!(
            WorkerResponse::decode_frame(&f, MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidField
        );

        // package_name_sha256 presence tag outside 0..=1 (present case: tag precedes 32 bytes).
        let f = forged_facts_frame(&base, |b| {
            let off = b.len() - 33;
            assert_eq!(b[off], 1);
            b[off] = 2;
        });
        assert_eq!(
            WorkerResponse::decode_frame(&f, MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidEnum
        );
        let mut no_pkg = base.clone();
        no_pkg.package_name_sha256 = None;
        let f = forged_facts_frame(&no_pkg, |b| {
            let last = b.len() - 1;
            assert_eq!(b[last], 0);
            b[last] = 0xff;
        });
        assert_eq!(
            WorkerResponse::decode_frame(&f, MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidEnum
        );

        // Tag claims a hash but the 32 bytes are missing.
        let f = forged_facts_frame(&no_pkg, |b| {
            let last = b.len() - 1;
            b[last] = 1;
        });
        assert_eq!(
            WorkerResponse::decode_frame(&f, MAX_FRAME_LEN).unwrap_err(),
            WireError::UnexpectedEof
        );
    }

    #[test]
    fn slice_chunk_rejects_oversize_and_empty_non_eof() {
        let too_big = WorkerResponse::SliceChunk {
            bytes: vec![0; MAX_SLICE_CHUNK_BYTES + 1],
            eof: true,
        };
        assert_eq!(
            too_big.encode_frame().unwrap_err(),
            WireError::SizeLimitExceeded
        );
        let stall = WorkerResponse::SliceChunk {
            bytes: Vec::new(),
            eof: false,
        };
        assert_eq!(stall.encode_frame().unwrap_err(), WireError::InvalidField);

        // Decoder rejects an oversized length prefix without reading the payload.
        let mut body = vec![9u8];
        body.extend_from_slice(&(MAX_SLICE_CHUNK_BYTES as u32 + 1).to_le_bytes());
        assert_eq!(
            WorkerResponse::decode_frame(&frame(&body), MAX_FRAME_LEN).unwrap_err(),
            WireError::SizeLimitExceeded
        );

        // Decoder rejects an empty chunk that does not mark eof.
        let mut body = vec![9u8];
        body.extend_from_slice(&0u32.to_le_bytes());
        body.push(0);
        assert_eq!(
            WorkerResponse::decode_frame(&frame(&body), MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidField
        );

        // Unknown response tag.
        assert_eq!(
            WorkerResponse::decode_frame(&frame(&[13]), MAX_FRAME_LEN).unwrap_err(),
            WireError::UnknownTag(13)
        );
    }
}

#[cfg(test)]
mod wave1_symbols_and_batch_tests {
    //! Wave 1 W1-B: symbol records, import stub/name locations, blocking `WaitJob`,
    //! and batched T2 decompilation.

    use super::*;
    use crate::token::{lookup_mnemonic, lookup_safe_token};

    fn roundtrip<T: WireCodec + PartialEq + fmt::Debug>(msg: &T) -> Vec<u8> {
        let bytes = msg.encode_frame().unwrap();
        assert_eq!(&T::decode_frame(&bytes, MAX_FRAME_LEN).unwrap(), msg);
        for cut in 0..bytes.len() {
            assert!(
                T::decode_frame(&bytes[..cut], MAX_FRAME_LEN).is_err(),
                "truncation at {cut} should fail"
            );
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(
            T::decode_frame(&extra, MAX_FRAME_LEN).unwrap_err(),
            WireError::TrailingBytes
        );
        bytes
    }

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    fn body_of<T: WireCodec>(msg: &T) -> Vec<u8> {
        let mut enc = Encoder::new();
        msg.encode_body(&mut enc).unwrap();
        enc.into_bytes()
    }

    /// Byte index of `h.kind` inside an encoded body that contains `h` exactly once.
    fn handle_kind_pos(body: &[u8], h: Handle) -> usize {
        let loc_len = match h.loc {
            HandleLoc::Va(_) | HandleLoc::FileOff(_) | HandleLoc::RoData(_) => 8,
            HandleLoc::ConstPool(_) | HandleLoc::UserStr(_) => 4,
        };
        let hits: Vec<usize> = body
            .windows(6)
            .enumerate()
            .filter(|(_, w)| *w == h.hash6)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(hits.len(), 1, "handle hash must occur exactly once");
        let pos = hits[0] - loc_len - 2;
        assert_eq!(body[pos], h.kind.as_u8());
        pos
    }

    fn sym(name: &[u8], off: u64) -> Handle {
        Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::FileOff(off), name)
    }

    fn fn_hash() -> FnContentHash {
        FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::digest(b"fn"),
        }
    }

    fn empty_facts() -> T0T1Facts {
        T0T1Facts {
            format: TargetFormatIsa::ElfX86_64,
            segs: vec![],
            fns: vec![],
            calls: vec![],
            xrefs: vec![],
            strs: vec![],
            imps: vec![],
            syms: vec![],
            asm_streams: vec![],
            fn_imms: Vec::new(),
            fn_algos: Vec::new(),
            fn_profiles: Vec::new(),
            fn_bounds: Vec::new(),
        }
    }

    fn fn_rec(sym: Option<Handle>, sym_safe_token: Option<u16>) -> FnRecord {
        FnRecord {
            entry_va: 0x1000,
            size: 16,
            is_lib: false,
            lib_safe_token: None,
            fn_content_hash: fn_hash(),
            block_count: 1,
            sym,
            sym_safe_token,
            flags: 0,
        }
    }

    fn imp_rec(handle: Handle, stub_va: Option<u64>, safe_token: Option<u16>) -> ImpRecord {
        ImpRecord {
            handle,
            va: 0x4000,
            safe_token,
            stub_va,
            file_off: 0x200,
            byte_len: 6,
        }
    }

    fn sym_rec(handle: Handle, va: Option<u64>, safe_token: Option<u16>) -> SymRecord {
        SymRecord {
            handle,
            va,
            file_off: 0x300,
            byte_len: 9,
            safe_token,
        }
    }

    fn facts_msg(f: T0T1Facts) -> WorkerResponse {
        WorkerResponse::T0T1Result(Box::new(f))
    }

    // ---------------------------------------------------------------- FnRecord

    #[test]
    fn fn_record_symbol_fields_roundtrip_in_every_combination() {
        let last = safe_tokens_len() - 1;
        for sym_h in [None, Some(sym(b"main", 0x10))] {
            for tok in [None, Some(0), lookup_safe_token("system"), Some(last)] {
                let mut f = empty_facts();
                f.fns = vec![fn_rec(sym_h, tok)];
                roundtrip(&facts_msg(f));
            }
        }
    }

    #[test]
    fn fn_record_rejects_non_sym_handle_and_unknown_safe_token() {
        let str_h = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(0x10), b"x");
        let mut f = empty_facts();
        f.fns = vec![fn_rec(Some(str_h), None)];
        assert_eq!(
            facts_msg(f).encode_frame().unwrap_err(),
            WireError::InvalidField
        );

        let mut f = empty_facts();
        f.fns = vec![fn_rec(None, Some(safe_tokens_len()))];
        assert_eq!(
            facts_msg(f).encode_frame().unwrap_err(),
            WireError::InvalidToken
        );

        // Decoder: forge the handle kind to `Str`.
        let h = sym(b"forged", 0x20);
        let mut f = empty_facts();
        f.fns = vec![fn_rec(Some(h), None)];
        let mut body = body_of(&facts_msg(f));
        let pos = handle_kind_pos(&body, h);
        body[pos] = HandleKind::Str.as_u8();
        assert_eq!(
            WorkerResponse::decode_frame(&frame(&body), MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidField
        );

        // Decoder: forge `sym_safe_token` past the table. With no other records after
        // `fns`, the body ends with: flag(1) idx(2) | fn flags (u32) | calls..syms,asm
        // counts (6 x u32).
        let mut f = empty_facts();
        f.fns = vec![fn_rec(None, Some(0))];
        let mut body = body_of(&facts_msg(f));
        let idx_pos = body.len() - 7 * 4 - 2;
        assert_eq!(body[idx_pos - 1], 1);
        body[idx_pos..idx_pos + 2].copy_from_slice(&safe_tokens_len().to_le_bytes());
        assert_eq!(
            WorkerResponse::decode_frame(&frame(&body), MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidToken
        );

        // Decoder: an option flag other than 0/1 is rejected.
        let mut f = empty_facts();
        f.fns = vec![fn_rec(None, None)];
        let mut body = body_of(&facts_msg(f));
        let flag_pos = body.len() - 7 * 4 - 1;
        assert_eq!(body[flag_pos], 0);
        body[flag_pos] = 2;
        assert_eq!(
            WorkerResponse::decode_frame(&frame(&body), MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidEnum
        );
    }

    // --------------------------------------------------------------- ImpRecord

    #[test]
    fn imp_record_stub_and_location_fields_roundtrip() {
        for stub in [None, Some(0), Some(0x401200), Some(u64::MAX)] {
            for tok in [None, lookup_safe_token("CreateFileW")] {
                let mut f = empty_facts();
                let mut imp = imp_rec(sym(b"CreateFileW", 0x200), stub, tok);
                imp.file_off = u64::MAX;
                imp.byte_len = u32::MAX;
                f.imps = vec![imp];
                roundtrip(&facts_msg(f));
            }
        }
    }

    #[test]
    fn imp_record_rejects_non_sym_handle_on_both_sides() {
        let str_h = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(0x10), b"x");
        let mut f = empty_facts();
        f.imps = vec![imp_rec(str_h, None, None)];
        assert_eq!(
            facts_msg(f).encode_frame().unwrap_err(),
            WireError::InvalidField
        );

        let h = sym(b"imp", 0x40);
        let mut f = empty_facts();
        f.imps = vec![imp_rec(h, Some(0x10), None)];
        let mut body = body_of(&facts_msg(f));
        let pos = handle_kind_pos(&body, h);
        body[pos] = HandleKind::Str.as_u8();
        assert_eq!(
            WorkerResponse::decode_frame(&frame(&body), MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidField
        );
    }

    // --------------------------------------------------------------- SymRecord

    #[test]
    fn sym_records_roundtrip_in_every_combination() {
        let mut f = empty_facts();
        let mut off = 0u64;
        for va in [None, Some(0), Some(0x401000)] {
            for tok in [
                None,
                lookup_safe_token("objc_msgSend"),
                lookup_safe_token("swift_once"),
            ] {
                off += 0x10;
                f.syms.push(sym_rec(sym(&off.to_le_bytes(), off), va, tok));
            }
        }
        assert_eq!(f.syms.len(), 9);
        roundtrip(&facts_msg(f));
    }

    #[test]
    fn sym_records_reject_bad_kind_bad_token_and_oversize() {
        // Encoder: non-Sym handle, out-of-table token, too many records.
        let str_h = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(0x10), b"x");
        let mut f = empty_facts();
        f.syms = vec![sym_rec(str_h, None, None)];
        assert_eq!(
            facts_msg(f).encode_frame().unwrap_err(),
            WireError::InvalidField
        );
        let mut f = empty_facts();
        f.syms = vec![sym_rec(sym(b"s", 1), None, Some(safe_tokens_len()))];
        assert_eq!(
            facts_msg(f).encode_frame().unwrap_err(),
            WireError::InvalidToken
        );
        let mut f = empty_facts();
        f.syms = vec![sym_rec(sym(b"s", 1), None, None); MAX_SYMS_PER_SLICE + 1];
        assert_eq!(
            facts_msg(f).encode_frame().unwrap_err(),
            WireError::SizeLimitExceeded
        );

        // Decoder: forged handle kind.
        let h = sym(b"sym", 0x80);
        let mut f = empty_facts();
        f.syms = vec![sym_rec(h, Some(0x401000), None)];
        let mut body = body_of(&facts_msg(f));
        let pos = handle_kind_pos(&body, h);
        body[pos] = HandleKind::Str.as_u8();
        assert_eq!(
            WorkerResponse::decode_frame(&frame(&body), MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidField
        );

        // Decoder: forged token index. Body ends with: flag(1) idx(2) | asm count(4).
        let mut f = empty_facts();
        f.syms = vec![sym_rec(sym(b"sym", 0x80), None, Some(0))];
        let mut body = body_of(&facts_msg(f));
        let idx_pos = body.len() - 4 - 2;
        assert_eq!(body[idx_pos - 1], 1);
        body[idx_pos..idx_pos + 2].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(
            WorkerResponse::decode_frame(&frame(&body), MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidToken
        );

        // Decoder: forged record count is rejected before any allocation.
        let mut body = body_of(&facts_msg(empty_facts()));
        let count_pos = body.len() - 8;
        body[count_pos..count_pos + 4]
            .copy_from_slice(&(MAX_SYMS_PER_SLICE as u32 + 1).to_le_bytes());
        assert_eq!(
            WorkerResponse::decode_frame(&frame(&body), MAX_FRAME_LEN).unwrap_err(),
            WireError::SizeLimitExceeded
        );
    }

    // ------------------------------------------------------------ DaemonRequest

    #[test]
    fn wait_job_roundtrips_and_has_a_fixed_layout() {
        let jid = JobId::from_parts(1_765_000_000_000, [3; 10]).unwrap();
        for timeout_secs in [0, 1, 30, u32::MAX] {
            let bytes = roundtrip(&DaemonRequest::WaitJob {
                job_id: jid,
                timeout_secs,
            });
            assert_eq!(bytes.len(), 4 + 1 + 16 + 4);
            assert_eq!(bytes[4], 10);
            assert_eq!(&bytes[5..21], &jid.to_bytes());
            assert_eq!(&bytes[21..], &timeout_secs.to_le_bytes());
        }
    }

    #[test]
    fn view_deep_roundtrips_and_has_a_fixed_layout() {
        let ws = SliceSha256::digest(b"slice");
        for (entry_va, wait, timeout_secs) in [
            (0, false, 0),
            (0x401000, true, 30),
            (u64::MAX, false, u32::MAX),
        ] {
            let req = DaemonRequest::ViewDeep {
                slice_sha256: ws,
                entry_va,
                wait,
                timeout_secs,
            };
            let bytes = roundtrip(&req);
            assert_eq!(bytes.len(), 4 + 1 + 32 + 8 + 1 + 4);
            assert_eq!(&bytes[..4], &((bytes.len() - 4) as u32).to_le_bytes());
            assert_eq!(bytes[4], 11);
            assert_eq!(&bytes[5..37], ws.as_bytes());
            assert_eq!(&bytes[37..45], &entry_va.to_le_bytes());
            assert_eq!(bytes[45], u8::from(wait));
            assert_eq!(&bytes[46..], &timeout_secs.to_le_bytes());

            // A non-canonical bool byte is rejected.
            let mut forged = bytes.clone();
            forged[45] = 2;
            assert_eq!(
                DaemonRequest::decode_frame(&forged, MAX_FRAME_LEN).unwrap_err(),
                WireError::InvalidEnum
            );
        }
    }

    #[test]
    fn preanalyze_roundtrips_and_has_a_fixed_layout() {
        let ws = SliceSha256::digest(b"whole-binary");
        for (wait, timeout_secs) in [(false, 0), (true, 1), (true, u32::MAX)] {
            let req = DaemonRequest::Preanalyze {
                slice_sha256: ws,
                wait,
                timeout_secs,
            };
            let bytes = roundtrip(&req);
            assert_eq!(bytes.len(), 4 + 1 + 32 + 1 + 4);
            assert_eq!(bytes[4], 12);
            assert_eq!(&bytes[5..37], ws.as_bytes());
            assert_eq!(bytes[37], u8::from(wait));
            assert_eq!(&bytes[38..], &timeout_secs.to_le_bytes());

            let mut forged = bytes.clone();
            forged[37] = 0xff;
            assert_eq!(
                DaemonRequest::decode_frame(&forged, MAX_FRAME_LEN).unwrap_err(),
                WireError::InvalidEnum
            );
        }
    }

    #[test]
    fn view_deep_and_preanalyze_do_not_collide_with_view_miss() {
        let ws = SliceSha256::digest(b"slice");
        let miss = DaemonRequest::ViewMiss {
            slice_sha256: ws,
            entry_va: 0x1000,
            kind: FnRenderKind::C,
            wait: true,
            timeout_secs: 5,
        }
        .encode_frame()
        .unwrap();
        let deep = DaemonRequest::ViewDeep {
            slice_sha256: ws,
            entry_va: 0x1000,
            wait: true,
            timeout_secs: 5,
        }
        .encode_frame()
        .unwrap();
        assert_eq!(miss[4], 2);
        assert_eq!(deep[4], 11);
        assert_ne!(miss, deep);

        // Body of tag 12 decoded as tag 11 is short, and vice versa leaves trailing bytes.
        let mut pre_as_deep = DaemonRequest::Preanalyze {
            slice_sha256: ws,
            wait: false,
            timeout_secs: 0,
        }
        .encode_frame()
        .unwrap();
        pre_as_deep[4] = 11;
        assert!(DaemonRequest::decode_frame(&pre_as_deep, MAX_FRAME_LEN).is_err());
        let mut deep_as_pre = deep.clone();
        deep_as_pre[4] = 12;
        assert!(DaemonRequest::decode_frame(&deep_as_pre, MAX_FRAME_LEN).is_err());
    }

    #[test]
    fn daemon_request_tags_after_eval_fn_are_unknown() {
        for tag in [0u8, 15, 16, u8::MAX] {
            assert_eq!(
                DaemonRequest::decode_frame(&frame(&[tag]), MAX_FRAME_LEN).unwrap_err(),
                WireError::UnknownTag(tag)
            );
        }
    }

    // ------------------------------------------------- V3 TargetFormatIsa rows

    #[test]
    fn every_target_format_isa_roundtrips_in_worker_responses() {
        for format in TargetFormatIsa::ALL {
            let bytes = roundtrip(&WorkerResponse::SliceTable {
                format,
                slices: vec![SliceRecord {
                    slice_id: SliceId::Thin,
                    offset: 0,
                    length: 4096,
                }],
            });
            assert_eq!(bytes[4], 1);
            assert_eq!(bytes[5], format.as_u8());

            let mut facts = empty_facts();
            facts.format = format;
            let bytes = roundtrip(&facts_msg(facts));
            assert_eq!(bytes[4], 2);
            assert_eq!(bytes[5], format.as_u8());
        }
    }

    #[test]
    fn unknown_target_format_isa_codes_are_rejected_on_decode() {
        let good = WorkerResponse::SliceTable {
            format: TargetFormatIsa::ElfMips,
            slices: vec![],
        }
        .encode_frame()
        .unwrap();
        assert_eq!(good[5], 15);
        for code in [0u8, 16, u8::MAX] {
            let mut forged = good.clone();
            forged[5] = code;
            assert_eq!(
                WorkerResponse::decode_frame(&forged, MAX_FRAME_LEN).unwrap_err(),
                WireError::InvalidEnum
            );
        }
    }

    // ------------------------------------------------------- DecompileT2Batch

    #[test]
    fn decompile_t2_batch_roundtrips_from_one_to_cap() {
        let ws = SliceSha256::digest(b"slice");
        for n in [1usize, 2, MAX_T2_BATCH_VAS] {
            roundtrip(&WorkerRequest::DecompileT2Batch {
                slice_sha256: ws,
                entry_vas: (0..n as u64).map(|i| 0x401000 + i * 0x40).rev().collect(),
            });
        }
    }

    #[test]
    fn decompile_t2_batch_rejects_empty_oversize_and_duplicates() {
        let ws = SliceSha256::digest(b"slice");
        let req = |entry_vas: Vec<u64>| WorkerRequest::DecompileT2Batch {
            slice_sha256: ws,
            entry_vas,
        };
        assert_eq!(
            req(vec![]).encode_frame().unwrap_err(),
            WireError::InvalidField
        );
        assert_eq!(
            req((0..=MAX_T2_BATCH_VAS as u64).collect())
                .encode_frame()
                .unwrap_err(),
            WireError::SizeLimitExceeded
        );
        assert_eq!(
            req(vec![0x10, 0x20, 0x10]).encode_frame().unwrap_err(),
            WireError::InvalidField
        );

        let forged = |vas: &[u64], count: u32| {
            let mut body = vec![10u8];
            body.extend_from_slice(ws.as_bytes());
            body.extend_from_slice(&count.to_le_bytes());
            for va in vas {
                body.extend_from_slice(&va.to_le_bytes());
            }
            WorkerRequest::decode_frame(&frame(&body), MAX_FRAME_LEN).unwrap_err()
        };
        assert_eq!(forged(&[], 0), WireError::InvalidField);
        assert_eq!(forged(&[0x10, 0x10], 2), WireError::InvalidField);
        assert_eq!(
            forged(&[0; MAX_T2_BATCH_VAS + 1], MAX_T2_BATCH_VAS as u32 + 1),
            WireError::SizeLimitExceeded
        );
        assert_eq!(forged(&[], u32::MAX), WireError::SizeLimitExceeded);
    }

    // ---------------------------------------------------- DecompileBatchResult

    fn all_diags() -> Vec<DiagCode> {
        (0..=u16::MAX).filter_map(DiagCode::from_u16).collect()
    }

    fn entry(entry_va: u64, tokens: Vec<Token>, diags: Vec<DiagCode>) -> DecompileBatchEntry {
        DecompileBatchEntry {
            entry_va,
            tokens,
            diags,
        }
    }

    #[test]
    fn decompile_batch_result_roundtrips_every_engine_and_diag() {
        let tokens = vec![
            Token::Keyword(Keyword::Return),
            Token::Layout(Layout::Space),
            Token::SafeToken(lookup_safe_token("WinExec").unwrap()),
            Token::Mnemonic(lookup_mnemonic("mov").unwrap()),
            Token::Punct(Punct::Semi),
        ];
        let diags = all_diags();
        assert!(!diags.is_empty() && diags.len() <= MAX_DIAGS_PER_BATCH_ENTRY);
        for engine in [
            RenderEngine::LyseDisasm,
            RenderEngine::Kuna,
            RenderEngine::Ghidra,
        ] {
            roundtrip(&WorkerResponse::DecompileBatchResult {
                engine,
                results: vec![
                    entry(0x401000, tokens.clone(), diags.clone()),
                    entry(0x401040, vec![], vec![]),
                    entry(0x401080, vec![], vec![DiagCode::DecompilerTimeout]),
                ],
            });
        }
        let full: Vec<_> = (0..MAX_T2_BATCH_VAS as u64)
            .map(|i| {
                entry(
                    i,
                    vec![Token::FnRef(i)],
                    vec![DiagCode::TailCallDetected; MAX_DIAGS_PER_BATCH_ENTRY],
                )
            })
            .collect();
        roundtrip(&WorkerResponse::DecompileBatchResult {
            engine: RenderEngine::Ghidra,
            results: full,
        });
    }

    #[test]
    fn decompile_batch_result_rejects_bad_shapes_on_encode() {
        let msg = |results: Vec<DecompileBatchEntry>| WorkerResponse::DecompileBatchResult {
            engine: RenderEngine::Kuna,
            results,
        };
        assert_eq!(
            msg(vec![]).encode_frame().unwrap_err(),
            WireError::InvalidField
        );
        assert_eq!(
            msg((0..=MAX_T2_BATCH_VAS as u64)
                .map(|i| entry(i, vec![], vec![]))
                .collect())
            .encode_frame()
            .unwrap_err(),
            WireError::SizeLimitExceeded
        );
        assert_eq!(
            msg(vec![entry(1, vec![], vec![]), entry(1, vec![], vec![])])
                .encode_frame()
                .unwrap_err(),
            WireError::InvalidField
        );
        assert_eq!(
            msg(vec![entry(
                1,
                vec![],
                vec![DiagCode::SimdOmitted; MAX_DIAGS_PER_BATCH_ENTRY + 1]
            )])
            .encode_frame()
            .unwrap_err(),
            WireError::SizeLimitExceeded
        );
        assert_eq!(
            msg(vec![entry(
                1,
                vec![Token::SafeToken(safe_tokens_len())],
                vec![]
            )])
            .encode_frame()
            .unwrap_err(),
            WireError::InvalidToken
        );
        assert_eq!(
            msg(vec![entry(
                1,
                vec![Token::Local(0); MAX_TOKENS_PER_STREAM + 1],
                vec![]
            )])
            .encode_frame()
            .unwrap_err(),
            WireError::SizeLimitExceeded
        );
    }

    #[test]
    fn decompile_batch_result_rejects_forged_bytes_on_decode() {
        // Layout: tag(1) engine(1) count(4) { va(8) ntok(4) tokens.. ndiag(4) diags(2 each) }
        let forged = |engine: u8, count: u32, entries: &[(u64, u32, &[u16])]| {
            let mut body = vec![10u8, engine];
            body.extend_from_slice(&count.to_le_bytes());
            for &(va, ndiag, diags) in entries {
                body.extend_from_slice(&va.to_le_bytes());
                body.extend_from_slice(&0u32.to_le_bytes());
                body.extend_from_slice(&ndiag.to_le_bytes());
                for d in diags {
                    body.extend_from_slice(&d.to_le_bytes());
                }
            }
            WorkerResponse::decode_frame(&frame(&body), MAX_FRAME_LEN)
        };
        let kuna = RenderEngine::Kuna.as_u8();

        assert_eq!(
            forged(kuna, 1, &[(7, 1, &[9])]).unwrap(),
            WorkerResponse::DecompileBatchResult {
                engine: RenderEngine::Kuna,
                results: vec![entry(7, vec![], vec![DiagCode::TailCallDetected])],
            }
        );
        assert_eq!(
            forged(0, 1, &[(7, 0, &[])]).unwrap_err(),
            WireError::InvalidEnum
        );
        assert_eq!(forged(kuna, 0, &[]).unwrap_err(), WireError::InvalidField);
        assert_eq!(
            forged(kuna, MAX_T2_BATCH_VAS as u32 + 1, &[]).unwrap_err(),
            WireError::SizeLimitExceeded
        );
        assert_eq!(
            forged(kuna, 2, &[(7, 0, &[]), (7, 0, &[])]).unwrap_err(),
            WireError::InvalidField
        );
        assert_eq!(
            forged(kuna, 1, &[(7, MAX_DIAGS_PER_BATCH_ENTRY as u32 + 1, &[])]).unwrap_err(),
            WireError::SizeLimitExceeded
        );
        assert_eq!(
            forged(kuna, 1, &[(7, 1, &[0])]).unwrap_err(),
            WireError::InvalidEnum
        );
        assert_eq!(
            forged(kuna, 1, &[(7, 1, &[u16::MAX])]).unwrap_err(),
            WireError::InvalidEnum
        );
    }

    /// First index past the end of `SAFE_TOKENS` (always invalid).
    fn safe_tokens_len() -> u16 {
        u16::try_from(crate::token::SAFE_TOKENS.len()).unwrap()
    }
}

#[cfg(test)]
mod v2_1a_fn_flags_and_handle_facts_tests {
    //! Wave 1 V2-1A: `FnRecord.flags` landmark bitmask and the compact `HandleFacts` wire.

    use super::*;
    use crate::token::{lookup_mnemonic, lookup_safe_token};

    fn roundtrip<T: WireCodec + PartialEq + fmt::Debug>(msg: &T) -> Vec<u8> {
        let bytes = msg.encode_frame().unwrap();
        assert_eq!(&T::decode_frame(&bytes, MAX_FRAME_LEN).unwrap(), msg);
        for cut in 0..bytes.len() {
            assert!(
                T::decode_frame(&bytes[..cut], MAX_FRAME_LEN).is_err(),
                "truncation at {cut} should fail"
            );
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(
            T::decode_frame(&extra, MAX_FRAME_LEN).unwrap_err(),
            WireError::TrailingBytes
        );
        bytes
    }

    fn body_of<T: WireCodec>(msg: &T) -> Vec<u8> {
        let mut enc = Encoder::new();
        msg.encode_body(&mut enc).unwrap();
        enc.into_bytes()
    }

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    fn fn_rec(entry_va: u64, flags: u32) -> FnRecord {
        FnRecord {
            entry_va,
            size: 16,
            is_lib: false,
            lib_safe_token: None,
            fn_content_hash: FnContentHash {
                alg: FnHashAlg::LyseFnHashV1,
                hash: Sha256::digest(b"fn"),
            },
            block_count: 3,
            sym: None,
            sym_safe_token: None,
            flags,
        }
    }

    fn sample_facts() -> T0T1Facts {
        let sym = |name: &[u8], off: u64| {
            Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::FileOff(off), name)
        };
        T0T1Facts {
            format: TargetFormatIsa::ElfX86_64,
            segs: vec![],
            fns: vec![
                fn_rec(0x1000, 0),
                fn_rec(0x1040, FN_FLAG_LOOP | FN_FLAG_BITMIX),
                fn_rec(0x1080, FN_FLAGS_KNOWN),
            ],
            calls: vec![],
            xrefs: vec![],
            strs: vec![
                StrRecord {
                    handle: Handle::from_raw_bytes(
                        HandleKind::Str,
                        HandleLoc::Va(0x3000),
                        b"secret",
                    ),
                    va: Some(0x3000),
                    file_off: 0x2000,
                    len: 6,
                },
                StrRecord {
                    handle: Handle::from_raw_bytes(
                        HandleKind::Str,
                        HandleLoc::FileOff(0x2100),
                        b"other",
                    ),
                    va: None,
                    file_off: 0x2100,
                    len: 5,
                },
            ],
            imps: vec![ImpRecord {
                handle: sym(b"malloc", 0x200),
                va: 0x4000,
                safe_token: lookup_safe_token("malloc"),
                stub_va: Some(0x1200),
                file_off: 0x200,
                byte_len: 6,
            }],
            syms: vec![
                SymRecord {
                    handle: sym(b"main", 0x300),
                    va: Some(0x1000),
                    file_off: 0x300,
                    byte_len: 4,
                    safe_token: lookup_safe_token("main"),
                },
                SymRecord {
                    handle: sym(b"undefined_ext", 0x310),
                    va: None,
                    file_off: 0x310,
                    byte_len: 13,
                    safe_token: None,
                },
            ],
            asm_streams: vec![],
            fn_imms: Vec::new(),
            fn_algos: Vec::new(),
            fn_profiles: Vec::new(),
            fn_bounds: Vec::new(),
        }
    }

    #[test]
    fn fn_flag_bits_are_distinct_single_bits_covering_known_mask() {
        let mut union = 0u32;
        for (bit, label) in FN_FLAG_LABELS {
            assert_eq!(bit.count_ones(), 1, "{label} must be a single bit");
            assert_eq!(union & bit, 0, "{label} overlaps another flag");
            assert!(label.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'));
            union |= bit;
        }
        assert_eq!(union, FN_FLAGS_KNOWN);
        assert_eq!(FN_FLAGS_KNOWN, 0b11_1111);
        assert_eq!(FN_FLAG_LOOP, 1);
        assert_eq!(FN_FLAG_SWITCH, 2);
        assert_eq!(FN_FLAG_CRYPTO_ISA, 4);
        assert_eq!(FN_FLAG_CRYPTO_CONST, 8);
        assert_eq!(FN_FLAG_BITMIX, 16);
        assert_eq!(FN_FLAG_RODATA_REF, 32);
    }

    #[test]
    fn format_fn_flags_is_canonical() {
        assert_eq!(format_fn_flags(0), "-");
        assert!(fn_flags_labels(0).is_empty());
        assert_eq!(
            format_fn_flags(FN_FLAGS_KNOWN),
            "loop,switch,crypto-isa,crypto-const,bitmix,rodata"
        );
        assert_eq!(format_fn_flags(FN_FLAG_LOOP), "loop");
        assert_eq!(format_fn_flags(FN_FLAG_SWITCH), "switch");
        assert_eq!(format_fn_flags(FN_FLAG_CRYPTO_ISA), "crypto-isa");
        assert_eq!(format_fn_flags(FN_FLAG_CRYPTO_CONST), "crypto-const");
        assert_eq!(format_fn_flags(FN_FLAG_BITMIX), "bitmix");
        assert_eq!(format_fn_flags(FN_FLAG_RODATA_REF), "rodata");
        // Ascending bit order regardless of how the mask was built.
        assert_eq!(
            format_fn_flags(FN_FLAG_RODATA_REF | FN_FLAG_LOOP),
            "loop,rodata"
        );
        assert_eq!(
            fn_flags_labels(FN_FLAG_BITMIX | FN_FLAG_SWITCH),
            vec!["switch", "bitmix"]
        );
        // Unknown bits never produce output.
        assert_eq!(format_fn_flags(1 << 31), "-");
        assert_eq!(format_fn_flags((1 << 6) | FN_FLAG_LOOP), "loop");
    }

    #[test]
    fn fn_record_flags_roundtrip_in_t0t1_result() {
        let facts = sample_facts();
        let msg = WorkerResponse::T0T1Result(Box::new(facts.clone()));
        roundtrip(&msg);
        let bytes = msg.encode_frame().unwrap();
        let WorkerResponse::T0T1Result(back) =
            WorkerResponse::decode_frame(&bytes, MAX_FRAME_LEN).unwrap()
        else {
            panic!("expected T0T1Result");
        };
        let flags: Vec<u32> = back.fns.iter().map(|f| f.flags).collect();
        assert_eq!(
            flags,
            vec![0, FN_FLAG_LOOP | FN_FLAG_BITMIX, FN_FLAGS_KNOWN]
        );
    }

    #[test]
    fn fn_record_flags_is_u32_le_after_sym_safe_token() {
        let mut facts = sample_facts();
        facts.fns = vec![fn_rec(0x1000, FN_FLAG_SWITCH | FN_FLAG_CRYPTO_CONST)];
        facts.strs.clear();
        facts.imps.clear();
        facts.syms.clear();
        let body = body_of(&WorkerResponse::T0T1Result(Box::new(facts)));
        // tag, format, segs=0, fns=1, then the fn record.
        let fn_start = 1 + 1 + 4 + 4;
        // entry_va, size, is_lib, lib_safe_token=None, alg+hash, block_count, sym=None, sym_safe_token=None.
        let flags_at = fn_start + 8 + 8 + 1 + 1 + 33 + 4 + 1 + 1;
        assert_eq!(
            body[flags_at..flags_at + 4],
            (FN_FLAG_SWITCH | FN_FLAG_CRYPTO_CONST).to_le_bytes()
        );
    }

    #[test]
    fn fn_record_unknown_flag_bits_are_rejected() {
        let mut facts = sample_facts();
        facts.fns = vec![fn_rec(0x1000, 1 << 6)];
        assert_eq!(
            WorkerResponse::T0T1Result(Box::new(facts.clone()))
                .encode_frame()
                .unwrap_err(),
            WireError::InvalidField
        );

        facts.fns = vec![fn_rec(0x1000, FN_FLAG_LOOP)];
        facts.strs.clear();
        facts.imps.clear();
        facts.syms.clear();
        let mut body = body_of(&WorkerResponse::T0T1Result(Box::new(facts)));
        let flags_at = 1 + 1 + 4 + 4 + 8 + 8 + 1 + 1 + 33 + 4 + 1 + 1;
        assert_eq!(body[flags_at..flags_at + 4], FN_FLAG_LOOP.to_le_bytes());
        body[flags_at + 3] = 0x80;
        assert_eq!(
            WorkerResponse::decode_frame(&frame(&body), MAX_FRAME_LEN).unwrap_err(),
            WireError::InvalidField
        );
    }

    #[test]
    fn handle_facts_from_t0t1_projects_handle_tables() {
        let facts = sample_facts();
        let sha = SliceSha256::digest(b"slice");
        let hf = HandleFacts::from_t0t1(sha, &facts);
        assert_eq!(hf.slice_sha256, sha);
        assert_eq!(hf.fn_vas, vec![0x1000, 0x1040, 0x1080]);
        assert_eq!(hf.strs, facts.strs);
        assert_eq!(hf.imps, facts.imps);
        assert_eq!(hf.syms, facts.syms);
    }

    #[test]
    fn handle_facts_roundtrip() {
        let sha = SliceSha256::digest(b"slice");
        let hf = HandleFacts::from_t0t1(sha, &sample_facts());
        roundtrip(&hf);
        let empty = HandleFacts {
            slice_sha256: sha,
            fn_vas: vec![],
            strs: vec![],
            imps: vec![],
            syms: vec![],
        };
        let bytes = roundtrip(&empty);
        // 32-byte slice hash + four zero counts.
        assert_eq!(bytes.len(), 4 + 32 + 4 * 4);
    }

    #[test]
    fn handle_facts_records_match_t0t1_result_bytes_and_skip_asm_streams() {
        let mut facts = sample_facts();
        let sha = SliceSha256::digest(b"slice");
        let hf = HandleFacts::from_t0t1(sha, &facts);
        let hf_body = body_of(&hf);
        let records = &hf_body[32 + 4 + 8 * hf.fn_vas.len()..];

        // With no asm_streams the T0T1Result body ends with str|imp|sym records + `u32` 0.
        let t_body = body_of(&WorkerResponse::T0T1Result(Box::new(facts.clone())));
        let (head, tail) = t_body.split_at(t_body.len() - 4);
        assert_eq!(tail, [0, 0, 0, 0]);
        assert!(head.ends_with(records));

        // Heavy asm_streams change nothing in the projection.
        let mov = lookup_mnemonic("mov").unwrap();
        facts.asm_streams = (0..64)
            .map(|i| FnTokenStream {
                entry_va: 0x1000 + i,
                tokens: vec![Token::Mnemonic(mov); 1024],
            })
            .collect();
        assert_eq!(HandleFacts::from_t0t1(sha, &facts), hf);
        let full = WorkerResponse::T0T1Result(Box::new(facts))
            .encode_frame()
            .unwrap();
        let compact = hf.encode_frame().unwrap();
        assert!(compact.len() * 100 < full.len());
    }

    #[test]
    fn handle_facts_enforces_caps() {
        let sha = SliceSha256::digest(b"slice");
        let base = HandleFacts {
            slice_sha256: sha,
            fn_vas: vec![],
            strs: vec![],
            imps: vec![],
            syms: vec![],
        };

        let over_fns = HandleFacts {
            fn_vas: vec![0; MAX_FNS + 1],
            ..base.clone()
        };
        assert_eq!(
            over_fns.encode_frame().unwrap_err(),
            WireError::SizeLimitExceeded
        );

        // Each count field claiming one past its cap is rejected before any allocation.
        let caps = [MAX_FNS, MAX_STRS, MAX_IMPS, MAX_SYMS_PER_SLICE];
        for (field, cap) in caps.into_iter().enumerate() {
            let mut body = body_of(&base);
            let at = 32 + 4 * field;
            body[at..at + 4].copy_from_slice(&((cap + 1) as u32).to_le_bytes());
            assert_eq!(
                HandleFacts::decode_frame(&frame(&body), MAX_FRAME_LEN).unwrap_err(),
                WireError::SizeLimitExceeded,
                "count field {field}"
            );
        }
    }

    #[test]
    fn handle_facts_rejects_wrong_handle_kinds() {
        let sha = SliceSha256::digest(b"slice");
        let mut hf = HandleFacts::from_t0t1(sha, &sample_facts());
        let str_handle = hf.strs[0].handle;
        hf.strs[0].handle.kind = HandleKind::Sym;
        assert_eq!(hf.encode_frame().unwrap_err(), WireError::InvalidField);
        hf.strs[0].handle = str_handle;
        hf.imps[0].handle.kind = HandleKind::Str;
        assert_eq!(hf.encode_frame().unwrap_err(), WireError::InvalidField);
        hf.imps.clear();
        hf.syms[0].handle.kind = HandleKind::Str;
        assert_eq!(hf.encode_frame().unwrap_err(), WireError::InvalidField);
    }
}

#[cfg(test)]
mod v10_wave2_semantic_facts_tests {
    //! V10 Wave 2: closed `fn_imm` / `fn_algo` / `fn_profile` / `fn_bounds` records
    //! carried in the optional trailer of `T0T1Result`.

    use super::*;

    fn roundtrip(msg: &WorkerResponse) -> Vec<u8> {
        let bytes = msg.encode_frame().unwrap();
        assert_eq!(
            &WorkerResponse::decode_frame(&bytes, MAX_FRAME_LEN).unwrap(),
            msg
        );
        for cut in 0..bytes.len() {
            assert!(
                WorkerResponse::decode_frame(&bytes[..cut], MAX_FRAME_LEN).is_err(),
                "truncation at {cut} should fail"
            );
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(
            WorkerResponse::decode_frame(&extra, MAX_FRAME_LEN).unwrap_err(),
            WireError::TrailingBytes
        );
        bytes
    }

    fn body_of(msg: &WorkerResponse) -> Vec<u8> {
        let mut enc = Encoder::new();
        msg.encode_body(&mut enc).unwrap();
        enc.into_bytes()
    }

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    fn decode_body_err(body: &[u8]) -> WireError {
        WorkerResponse::decode_frame(&frame(body), MAX_FRAME_LEN).unwrap_err()
    }

    fn msg(f: T0T1Facts) -> WorkerResponse {
        WorkerResponse::T0T1Result(Box::new(f))
    }

    fn empty_facts() -> T0T1Facts {
        T0T1Facts {
            format: TargetFormatIsa::ElfX86_64,
            segs: vec![],
            fns: vec![],
            calls: vec![],
            xrefs: vec![],
            strs: vec![],
            imps: vec![],
            syms: vec![],
            asm_streams: vec![],
            fn_imms: Vec::new(),
            fn_algos: Vec::new(),
            fn_profiles: Vec::new(),
            fn_bounds: Vec::new(),
        }
    }

    fn imm(width: u8) -> FnImmRecord {
        FnImmRecord {
            fn_va: 0x1000,
            insn_va: 0x1004,
            val: 0x9e37_79b9_7f4a_7c15,
            width,
        }
    }

    fn algo(tag: AlgoTag, hits: u16, total: u16) -> FnAlgoRecord {
        FnAlgoRecord {
            fn_va: 0x1000,
            tag,
            hits,
            total,
        }
    }

    fn profile(fn_va: u64) -> FnProfileRecord {
        FnProfileRecord {
            fn_va,
            n_loops: 1,
            n_mul: 2,
            n_rot: 3,
            n_xor: 4,
            n_tbl: 5,
            n_simd: 6,
        }
    }

    fn bounds(guard_arg: u8) -> FnBoundsRecord {
        FnBoundsRecord {
            fn_va: 0x2000,
            frame_bytes: 0x120,
            buf_slot_off: -0x110,
            buf_slot_bytes: 0x100,
            guard_arg,
            guard_kind: BoundsGuardKind::SignedMaxNoNegCheck,
            guard_lo: 0,
            guard_hi: 0x100,
            sink_kind: BoundsSinkKind::Memcpy,
            verdict: BoundsVerdict::SignedGuardBypass,
        }
    }

    /// Wire sizes of one record of each list.
    const IMM_LEN: usize = 8 + 8 + 8 + 1;
    const ALGO_LEN: usize = 8 + 1 + 2 + 2;
    const PROFILE_LEN: usize = 8 + 6 * 2;
    const BOUNDS_LEN: usize = 8 + 4 + 4 + 4 + 1 + 1 + 8 + 8 + 1 + 1;

    // ------------------------------------------------------------------ enums

    #[test]
    fn closed_enum_labels_are_pinned() {
        let algo_labels: Vec<_> = AlgoTag::ALL.iter().map(|t| t.as_str()).collect();
        assert_eq!(
            algo_labels,
            [
                "xxhash64",
                "xxhash32",
                "murmur3",
                "siphash",
                "fnv1a",
                "splitmix64",
                "crc32",
                "crc32c",
                "adler32",
                "sha256",
                "sha1",
                "sha512",
                "md5",
                "blake2",
                "aes",
                "chacha",
                "salsa20",
                "xtea",
                "tea",
                "rc4",
                "des",
                "blowfish",
                "base64",
                "zlib",
                "simd-vector",
                "jump-table",
                "bitmix-loop",
            ]
        );
        let guard: Vec<_> = BoundsGuardKind::ALL.iter().map(|k| k.as_str()).collect();
        assert_eq!(
            guard,
            [
                "none",
                "unsigned-range",
                "unsigned-max",
                "signed-max-no-neg-check"
            ]
        );
        let sink: Vec<_> = BoundsSinkKind::ALL.iter().map(|k| k.as_str()).collect();
        assert_eq!(
            sink,
            [
                "none",
                "memcpy",
                "strcpy",
                "sprintf",
                "inline-copy",
                "stack-write"
            ]
        );
        let verdict: Vec<_> = BoundsVerdict::ALL.iter().map(|v| v.as_str()).collect();
        assert_eq!(
            verdict,
            [
                "unknown",
                "within-stack-slot",
                "exceeds-stack-slot",
                "signed-guard-bypass"
            ]
        );
    }

    #[test]
    fn closed_enums_are_dense_and_invert() {
        // `ALL` is in discriminant order, `from_u8` / `from_label` invert `as_u8` /
        // `as_str`, and the first value past the table is rejected.
        macro_rules! check {
            ($ty:ty) => {{
                for (i, v) in <$ty>::ALL.into_iter().enumerate() {
                    assert_eq!(usize::from(v.as_u8()), i);
                    assert_eq!(<$ty>::from_u8(v.as_u8()), Some(v));
                    assert_eq!(<$ty>::from_label(v.as_str()), Some(v));
                    let s = v.as_str();
                    assert!(
                        !s.is_empty()
                            && s.bytes()
                                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                        "{s:?}"
                    );
                }
                let n = <$ty>::ALL.len();
                for b in n..=usize::from(u8::MAX) {
                    assert_eq!(<$ty>::from_u8(b as u8), None);
                }
                assert_eq!(<$ty>::from_label(""), None);
                assert_eq!(<$ty>::from_label("XXHASH64"), None);
            }};
        }
        check!(AlgoTag);
        check!(BoundsGuardKind);
        check!(BoundsSinkKind);
        check!(BoundsVerdict);
        assert_eq!(AlgoTag::BitmixLoop.as_u8(), 26);
        assert_eq!(BoundsSinkKind::StackIndexedWrite.as_u8(), 5);
    }

    // -------------------------------------------------------------- roundtrip

    #[test]
    fn semantic_records_roundtrip_with_extreme_values() {
        let mut f = empty_facts();
        f.fn_imms = [1u8, 2, 4, 8]
            .into_iter()
            .map(|w| FnImmRecord {
                fn_va: u64::MAX,
                insn_va: u64::MAX - u64::from(w),
                val: u64::MAX,
                width: w,
            })
            .collect();
        f.fn_algos = AlgoTag::ALL
            .into_iter()
            .enumerate()
            .map(|(i, tag)| FnAlgoRecord {
                fn_va: 0x1000 + i as u64,
                tag,
                hits: 1 + i as u16,
                total: if i % 2 == 0 { u16::MAX } else { 1 + i as u16 },
            })
            .collect();
        f.fn_profiles = vec![
            profile(0),
            FnProfileRecord {
                fn_va: u64::MAX,
                n_loops: u16::MAX,
                n_mul: u16::MAX,
                n_rot: u16::MAX,
                n_xor: u16::MAX,
                n_tbl: u16::MAX,
                n_simd: u16::MAX,
            },
        ];
        let mut bs = Vec::new();
        for (i, guard_kind) in BoundsGuardKind::ALL.into_iter().enumerate() {
            for sink_kind in BoundsSinkKind::ALL {
                for verdict in BoundsVerdict::ALL {
                    bs.push(FnBoundsRecord {
                        fn_va: 0x4000 + bs.len() as u64,
                        frame_bytes: u32::MAX,
                        buf_slot_off: if i % 2 == 0 { i32::MIN } else { i32::MAX },
                        buf_slot_bytes: u32::MAX,
                        guard_arg: (bs.len() % 7) as u8,
                        guard_kind,
                        guard_lo: u64::MAX,
                        guard_hi: 0,
                        sink_kind,
                        verdict,
                    });
                }
            }
        }
        f.fn_bounds = bs;
        roundtrip(&msg(f));
    }

    #[test]
    fn each_list_alone_roundtrips_with_exact_trailer_size() {
        let base_len = body_of(&msg(empty_facts())).len();
        let cases: [(T0T1Facts, usize); 4] = [
            (
                T0T1Facts {
                    fn_imms: vec![imm(4)],
                    ..empty_facts()
                },
                IMM_LEN,
            ),
            (
                T0T1Facts {
                    fn_algos: vec![algo(AlgoTag::Crc32, 3, 4)],
                    ..empty_facts()
                },
                ALGO_LEN,
            ),
            (
                T0T1Facts {
                    fn_profiles: vec![profile(0x1000)],
                    ..empty_facts()
                },
                PROFILE_LEN,
            ),
            (
                T0T1Facts {
                    fn_bounds: vec![bounds(MAX_BOUNDS_GUARD_ARG)],
                    ..empty_facts()
                },
                BOUNDS_LEN,
            ),
        ];
        for (f, rec_len) in cases {
            let m = msg(f);
            roundtrip(&m);
            assert_eq!(body_of(&m).len(), base_len + 4 * 4 + rec_len);
        }
    }

    #[test]
    fn empty_semantics_keep_pre_wave2_bytes_and_one_encoding() {
        // No trailer: the body still ends with the `asm_streams` count.
        let body = body_of(&msg(empty_facts()));
        assert_eq!(
            body,
            [2, TargetFormatIsa::ElfX86_64.as_u8()]
                .iter()
                .copied()
                .chain([0u8; 4 * 8])
                .collect::<Vec<_>>()
        );
        roundtrip(&msg(empty_facts()));

        // Four zero counts are a second spelling of "no records": rejected.
        let mut zeros = body.clone();
        zeros.extend_from_slice(&[0u8; 16]);
        assert_eq!(decode_body_err(&zeros), WireError::InvalidField);

        // A partial trailer is a truncated frame.
        for n in 1..16 {
            let mut partial = body.clone();
            partial.extend(std::iter::repeat_n(0u8, n));
            assert_eq!(decode_body_err(&partial), WireError::UnexpectedEof, "{n}");
        }
    }

    // ------------------------------------------------------- encode rejection

    #[test]
    fn encoder_rejects_invalid_fields() {
        for width in [0u8, 3, 5, 6, 7, 9, 16, u8::MAX] {
            let f = T0T1Facts {
                fn_imms: vec![imm(width)],
                ..empty_facts()
            };
            assert_eq!(
                msg(f).encode_frame().unwrap_err(),
                WireError::InvalidField,
                "width {width}"
            );
        }
        for (hits, total) in [(0u16, 0u16), (0, 5), (6, 5), (u16::MAX, 1)] {
            let f = T0T1Facts {
                fn_algos: vec![algo(AlgoTag::Aes, hits, total)],
                ..empty_facts()
            };
            assert_eq!(
                msg(f).encode_frame().unwrap_err(),
                WireError::InvalidField,
                "{hits}/{total}"
            );
        }
        for guard_arg in [MAX_BOUNDS_GUARD_ARG + 1, u8::MAX] {
            let f = T0T1Facts {
                fn_bounds: vec![bounds(guard_arg)],
                ..empty_facts()
            };
            assert_eq!(msg(f).encode_frame().unwrap_err(), WireError::InvalidField);
        }
    }

    #[test]
    fn encoder_enforces_caps() {
        let over = [
            T0T1Facts {
                fn_imms: vec![imm(8); MAX_FN_IMMS + 1],
                ..empty_facts()
            },
            T0T1Facts {
                fn_algos: vec![algo(AlgoTag::Md5, 1, 1); MAX_FN_ALGOS + 1],
                ..empty_facts()
            },
            T0T1Facts {
                fn_profiles: vec![profile(0); MAX_FNS + 1],
                ..empty_facts()
            },
            T0T1Facts {
                fn_bounds: vec![bounds(0); MAX_FNS + 1],
                ..empty_facts()
            },
        ];
        for f in over {
            assert_eq!(
                msg(f).encode_frame().unwrap_err(),
                WireError::SizeLimitExceeded
            );
        }
        // Exactly at the cap still encodes.
        let at_cap = T0T1Facts {
            fn_algos: vec![algo(AlgoTag::Md5, 1, 1); MAX_FN_ALGOS],
            ..empty_facts()
        };
        roundtrip_quick(&msg(at_cap));
    }

    fn roundtrip_quick(m: &WorkerResponse) {
        let bytes = m.encode_frame().unwrap();
        assert_eq!(
            &WorkerResponse::decode_frame(&bytes, MAX_FRAME_LEN).unwrap(),
            m
        );
    }

    // ------------------------------------------------------- decode rejection

    #[test]
    fn decoder_rejects_forged_imm_width() {
        let body = body_of(&msg(T0T1Facts {
            fn_imms: vec![imm(4)],
            ..empty_facts()
        }));
        // Trailer: [1][imm][0][0][0]; `width` is the record's last byte.
        let width_pos = body.len() - 3 * 4 - 1;
        assert_eq!(body[width_pos], 4);
        for w in [0u8, 3, 9, u8::MAX] {
            let mut b = body.clone();
            b[width_pos] = w;
            assert_eq!(decode_body_err(&b), WireError::InvalidField, "width {w}");
        }
    }

    #[test]
    fn decoder_rejects_forged_algo_tag_and_score() {
        let body = body_of(&msg(T0T1Facts {
            fn_algos: vec![algo(AlgoTag::Sha256, 3, 4)],
            ..empty_facts()
        }));
        // Trailer: [0][1][algo][0][0].
        let rec = body.len() - 2 * 4 - ALGO_LEN;
        assert_eq!(body[rec + 8], AlgoTag::Sha256.as_u8());

        for tag in [AlgoTag::ALL.len() as u8, u8::MAX] {
            let mut b = body.clone();
            b[rec + 8] = tag;
            assert_eq!(decode_body_err(&b), WireError::InvalidEnum, "tag {tag}");
        }
        for (hits, total) in [(0u16, 4u16), (5, 4), (1, 0)] {
            let mut b = body.clone();
            b[rec + 9..rec + 11].copy_from_slice(&hits.to_le_bytes());
            b[rec + 11..rec + 13].copy_from_slice(&total.to_le_bytes());
            assert_eq!(
                decode_body_err(&b),
                WireError::InvalidField,
                "{hits}/{total}"
            );
        }
    }

    #[test]
    fn decoder_rejects_forged_bounds_fields() {
        let body = body_of(&msg(T0T1Facts {
            fn_bounds: vec![bounds(2)],
            ..empty_facts()
        }));
        // Trailer: [0][0][0][1][bounds]; the record ends the body.
        let rec = body.len() - BOUNDS_LEN;
        let (arg, guard, sink, verdict) = (rec + 20, rec + 21, rec + 38, rec + 39);
        assert_eq!(body[arg], 2);
        assert_eq!(body[guard], BoundsGuardKind::SignedMaxNoNegCheck.as_u8());
        assert_eq!(body[sink], BoundsSinkKind::Memcpy.as_u8());
        assert_eq!(body[verdict], BoundsVerdict::SignedGuardBypass.as_u8());

        let forge = |pos: usize, v: u8| {
            let mut b = body.clone();
            b[pos] = v;
            decode_body_err(&b)
        };
        assert_eq!(
            forge(arg, MAX_BOUNDS_GUARD_ARG + 1),
            WireError::InvalidField
        );
        assert_eq!(forge(arg, u8::MAX), WireError::InvalidField);
        assert_eq!(
            forge(guard, BoundsGuardKind::ALL.len() as u8),
            WireError::InvalidEnum
        );
        assert_eq!(
            forge(sink, BoundsSinkKind::ALL.len() as u8),
            WireError::InvalidEnum
        );
        assert_eq!(
            forge(verdict, BoundsVerdict::ALL.len() as u8),
            WireError::InvalidEnum
        );
    }

    #[test]
    fn decoder_rejects_counts_past_caps_before_reading_records() {
        let body = body_of(&msg(T0T1Facts {
            fn_bounds: vec![bounds(0)],
            ..empty_facts()
        }));
        let trailer = body.len() - BOUNDS_LEN - 4 * 4;
        let caps = [MAX_FN_IMMS, MAX_FN_ALGOS, MAX_FNS, MAX_FNS];
        for (i, cap) in caps.into_iter().enumerate() {
            let at = trailer + 4 * i;
            let mut b = body.clone();
            b[at..at + 4].copy_from_slice(&((cap + 1) as u32).to_le_bytes());
            assert_eq!(
                decode_body_err(&b),
                WireError::SizeLimitExceeded,
                "count field {i}"
            );
        }
    }
}
