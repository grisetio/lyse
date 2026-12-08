#![forbid(unsafe_code)]

//! Verification attestations, verdict semantics, policy validation, seed derivation,
//! and stingy failure feedback (§5.8, §7.1–§7.5, INV-ATT-1..5).

use core::fmt;
use core::str::FromStr;

use crate::exit_code::ExitCode;
use crate::hash::{HmacSha256, Sha256Hasher, hex_encode};
use crate::id::{BinarySha256, FnContentHash, FnHashAlg, Sha256, SliceId};

/// Domain prefix prepended to canonical attestation payload bytes before Ed25519 signing (§7.1).
pub const ATTESTATION_DOMAIN: &[u8] = b"lyse-attest-v1";

/// Domain prefix used for seed derivation and seed commitment (§7.1).
pub const SEED_DOMAIN: &[u8] = b"lyse-seed-v1";

/// Current attestation payload schema version.
pub const ATTESTATION_SCHEMA_VERSION: u32 = 1;

/// Default minimum target basic-block coverage for `equiv` `pass`: 0.90 (9000 basis points, §7.3).
pub const DEFAULT_MIN_BLOCK_COVERAGE_BPS: u32 = 9000;
pub const DEFAULT_MIN_BLOCK_COVERAGE: f64 = 0.90;

/// Default minimum generated input corpus size for `equiv` `pass` (§7.3).
pub const DEFAULT_MIN_CORPUS_CASES: u32 = 1024;

/// Maximum length of a diverging input reported in [`FailFeedback`].
pub const MAX_FAIL_INPUT_BYTES: usize = 4096;

/// Maximum number of evidence zones in one attestation.
pub const MAX_EVIDENCE_ZONES: usize = 8;

/// Maximum number of assumptions in one attestation.
pub const MAX_ASSUMPTIONS: usize = 32;

/// Errors when encoding, decoding, or validating an attestation payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestError {
    InvalidDomainPrefix,
    UnsupportedSchemaVersion(u32),
    UnexpectedEof,
    TrailingBytes,
    InvalidEnum,
    InvalidSliceId,
    InvalidCoverage,
    EmptyEvidenceZones,
    UnsortedOrDuplicateZones,
    UnsortedOrDuplicateAssumptions,
    SizeLimitExceeded,
    InvalidFailFeedback,
}

impl fmt::Display for AttestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomainPrefix => {
                f.write_str("missing or invalid lyse-attest-v1 domain prefix")
            }
            Self::UnsupportedSchemaVersion(v) => {
                write!(f, "unsupported attestation schema_version: {v}")
            }
            Self::UnexpectedEof => f.write_str("unexpected EOF while decoding attestation"),
            Self::TrailingBytes => f.write_str("trailing bytes after attestation payload"),
            Self::InvalidEnum => f.write_str("out-of-range enum value in attestation"),
            Self::InvalidSliceId => f.write_str("invalid slice_id in attestation"),
            Self::InvalidCoverage => f.write_str("invalid coverage (hit_blocks > total_blocks)"),
            Self::EmptyEvidenceZones => f.write_str("evidence_zones must not be empty"),
            Self::UnsortedOrDuplicateZones => {
                f.write_str("evidence_zones must be strictly sorted and unique")
            }
            Self::UnsortedOrDuplicateAssumptions => {
                f.write_str("assumptions must be strictly sorted and unique")
            }
            Self::SizeLimitExceeded => f.write_str("attestation field exceeds cap"),
            Self::InvalidFailFeedback => f.write_str("invalid FailFeedback payload"),
        }
    }
}

impl std::error::Error for AttestError {}

/// Host/guest isolation tier (§5.8).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IsolationTier {
    MicrovmStrict = 1,
    ProcessJailedDegraded = 2,
}

impl IsolationTier {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::MicrovmStrict),
            2 => Some(Self::ProcessJailedDegraded),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MicrovmStrict => "microvm-strict",
            Self::ProcessJailedDegraded => "process-jailed-degraded",
        }
    }
}

impl fmt::Display for IsolationTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for IsolationTier {
    type Err = AttestError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "microvm-strict" => Ok(Self::MicrovmStrict),
            "process-jailed-degraded" => Ok(Self::ProcessJailedDegraded),
            _ => Err(AttestError::InvalidEnum),
        }
    }
}

/// Evidence zone contributing to an attestation (§5.2, §7.1). Wave 1 uses `Zone2B` only.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceZone {
    Zone2B = 1,
}

impl EvidenceZone {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Zone2B),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zone2B => "2B",
        }
    }
}

/// Verification check mode (§3.1, §7.3, §7.4).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CheckMode {
    Bytes = 1,
    Equiv = 2,
}

impl CheckMode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Bytes),
            2 => Some(Self::Equiv),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bytes => "bytes",
            Self::Equiv => "equiv",
        }
    }
}

impl fmt::Display for CheckMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CheckMode {
    type Err = AttestError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "bytes" => Ok(Self::Bytes),
            "equiv" => Ok(Self::Equiv),
            _ => Err(AttestError::InvalidEnum),
        }
    }
}

/// Typed reason explaining an `Inconclusive` verdict (§7.2).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InconclusiveReason {
    LowCoverage = 1,
    FpSimd = 2,
    UnsupportedInsn = 3,
    BudgetExhausted = 4,
    UnstubbedCall = 5,
    FnHashMismatch = 6,
    /// The candidate implementation failed to compile in Zone 2B; no case ran.
    CompileError = 7,
    /// The compiled candidate could not be relocated or linked against its stubs; no case ran.
    RelocError = 8,
}

impl InconclusiveReason {
    pub const ALL: [Self; 8] = [
        Self::LowCoverage,
        Self::FpSimd,
        Self::UnsupportedInsn,
        Self::BudgetExhausted,
        Self::UnstubbedCall,
        Self::FnHashMismatch,
        Self::CompileError,
        Self::RelocError,
    ];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::LowCoverage),
            2 => Some(Self::FpSimd),
            3 => Some(Self::UnsupportedInsn),
            4 => Some(Self::BudgetExhausted),
            5 => Some(Self::UnstubbedCall),
            6 => Some(Self::FnHashMismatch),
            7 => Some(Self::CompileError),
            8 => Some(Self::RelocError),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LowCoverage => "low_coverage",
            Self::FpSimd => "fp_simd",
            Self::UnsupportedInsn => "unsupported_insn",
            Self::BudgetExhausted => "budget_exhausted",
            Self::UnstubbedCall => "unstubbed_call",
            Self::FnHashMismatch => "fn_hash_mismatch",
            Self::CompileError => "compile_error",
            Self::RelocError => "reloc_error",
        }
    }
}

impl fmt::Display for InconclusiveReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InconclusiveReason {
    type Err = AttestError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "low_coverage" => Ok(Self::LowCoverage),
            "fp_simd" => Ok(Self::FpSimd),
            "unsupported_insn" => Ok(Self::UnsupportedInsn),
            "budget_exhausted" => Ok(Self::BudgetExhausted),
            "unstubbed_call" => Ok(Self::UnstubbedCall),
            "fn_hash_mismatch" => Ok(Self::FnHashMismatch),
            "compile_error" => Ok(Self::CompileError),
            "reloc_error" => Ok(Self::RelocError),
            _ => Err(AttestError::InvalidEnum),
        }
    }
}

/// Typed verification verdict (§7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    Pass,
    Fail,
    Inconclusive(InconclusiveReason),
    Unsupported,
}

impl Verdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Inconclusive(_) => "inconclusive",
            Self::Unsupported => "unsupported",
        }
    }

    pub const fn inconclusive_reason(self) -> Option<InconclusiveReason> {
        match self {
            Self::Inconclusive(r) => Some(r),
            _ => None,
        }
    }

    /// Map verdict to its CLI `--wait` exit code (§3.8).
    pub const fn exit_code(self) -> ExitCode {
        match self {
            Self::Pass => ExitCode::Success,
            Self::Fail => ExitCode::CheckFail,
            Self::Inconclusive(_) => ExitCode::CheckInconclusive,
            Self::Unsupported => ExitCode::Unsupported,
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pass => f.write_str("pass"),
            Self::Fail => f.write_str("fail"),
            Self::Inconclusive(r) => write!(f, "inconclusive({r})"),
            Self::Unsupported => f.write_str("unsupported"),
        }
    }
}

/// Observable class compared by `check --mode equiv` (§7.3, INV-ATT-5).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObservableKind {
    ReturnValue = 1,
    OutBuffer = 2,
    WrittenPage = 3,
    StubCallSeq = 4,
    Fault = 5,
}

impl ObservableKind {
    pub const ALL: [Self; 5] = [
        Self::ReturnValue,
        Self::OutBuffer,
        Self::WrittenPage,
        Self::StubCallSeq,
        Self::Fault,
    ];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ReturnValue),
            2 => Some(Self::OutBuffer),
            3 => Some(Self::WrittenPage),
            4 => Some(Self::StubCallSeq),
            5 => Some(Self::Fault),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReturnValue => "return_value",
            Self::OutBuffer => "out_buffer",
            Self::WrittenPage => "written_page",
            Self::StubCallSeq => "stub_call_seq",
            Self::Fault => "fault",
        }
    }
}

impl fmt::Display for ObservableKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed assumption code recorded in an attestation (§7.1, §7.3).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AssumptionCode {
    BoundedCorpus = 1,
    StubbedExternals = 2,
    ConstrainedInputDomain = 3,
    NoFloatingPoint = 4,
    NoSimd = 5,
    PacIgnored = 6,
    AbiSubset = 7,
    ConstOnly = 8,
    SingleThreaded = 9,
    DeterministicMemory = 10,
    ProcessJailedDegraded = 11,
}

impl AssumptionCode {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::BoundedCorpus),
            2 => Some(Self::StubbedExternals),
            3 => Some(Self::ConstrainedInputDomain),
            4 => Some(Self::NoFloatingPoint),
            5 => Some(Self::NoSimd),
            6 => Some(Self::PacIgnored),
            7 => Some(Self::AbiSubset),
            8 => Some(Self::ConstOnly),
            9 => Some(Self::SingleThreaded),
            10 => Some(Self::DeterministicMemory),
            11 => Some(Self::ProcessJailedDegraded),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BoundedCorpus => "bounded_corpus",
            Self::StubbedExternals => "stubbed_externals",
            Self::ConstrainedInputDomain => "constrained_input_domain",
            Self::NoFloatingPoint => "no_floating_point",
            Self::NoSimd => "no_simd",
            Self::PacIgnored => "pac_ignored",
            Self::AbiSubset => "abi_subset",
            Self::ConstOnly => "const_only",
            Self::SingleThreaded => "single_threaded",
            Self::DeterministicMemory => "deterministic_memory",
            Self::ProcessJailedDegraded => "process_jailed_degraded",
        }
    }
}

impl fmt::Display for AssumptionCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed target triple identifier for Zone 2B candidate compilation (INV-2B-5, §7.1).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetTriple {
    X86_64LinuxGnu = 1,
    Aarch64LinuxGnu = 2,
    X86_64AppleDarwin = 3,
    Arm64AppleDarwin = 4,
    Arm64eAppleDarwin = 5,
    X86_64PcWindowsMsvc = 6,
}

impl TargetTriple {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::X86_64LinuxGnu),
            2 => Some(Self::Aarch64LinuxGnu),
            3 => Some(Self::X86_64AppleDarwin),
            4 => Some(Self::Arm64AppleDarwin),
            5 => Some(Self::Arm64eAppleDarwin),
            6 => Some(Self::X86_64PcWindowsMsvc),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64LinuxGnu => "x86_64-unknown-linux-gnu",
            Self::Aarch64LinuxGnu => "aarch64-unknown-linux-gnu",
            Self::X86_64AppleDarwin => "x86_64-apple-darwin",
            Self::Arm64AppleDarwin => "arm64-apple-darwin",
            Self::Arm64eAppleDarwin => "arm64e-apple-darwin",
            Self::X86_64PcWindowsMsvc => "x86_64-pc-windows-msvc",
        }
    }
}

/// C ABI data model (INV-2B-5, §7.1).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DataModel {
    Lp64 = 1,
    Llp64 = 2,
    Ilp32 = 3,
}

impl DataModel {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Lp64),
            2 => Some(Self::Llp64),
            3 => Some(Self::Ilp32),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lp64 => "LP64",
            Self::Llp64 => "LLP64",
            Self::Ilp32 => "ILP32",
        }
    }
}

/// Structured `target_arch_abi` field (§7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TargetArchAbi {
    pub triple: TargetTriple,
    pub data_model: DataModel,
}

/// Target basic-block coverage recorded in an attestation (§7.1, §7.3, §7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockCoverage {
    pub hit_blocks: u32,
    pub total_blocks: u32,
}

impl BlockCoverage {
    pub const fn is_valid(self) -> bool {
        self.hit_blocks <= self.total_blocks
    }

    /// True iff `total_blocks > 0` and `hit_blocks / total_blocks >= min_bps / 10_000`.
    pub const fn meets_threshold_bps(self, min_bps: u32) -> bool {
        if self.total_blocks == 0 || self.hit_blocks > self.total_blocks {
            return false;
        }
        (self.hit_blocks as u64) * 10_000 >= (self.total_blocks as u64) * (min_bps as u64)
    }
}

/// Complete 20-field attestation payload in exact §7.1 order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationPayload {
    // 1
    pub schema_version: u32,
    // 2
    pub key_id: [u8; 16],
    // 3
    pub nonce: [u8; 32],
    // 4
    pub binary_sha256: BinarySha256,
    // 5
    pub slice_id: SliceId,
    // 6
    pub entry_va: u64,
    // 7
    pub fn_content_hash: FnContentHash,
    // 8
    pub claim_hash: Sha256,
    // 9
    pub verifier_image_hash: Sha256,
    // 10
    pub sleigh_spec_hash: Sha256,
    // 11
    pub check_spec_hash: Sha256,
    // 12
    pub stub_spec_hash: Sha256,
    // 13
    pub input_domain_hash: Sha256,
    // 14
    pub seed_commitment: Sha256,
    // 15
    pub target_arch_abi: TargetArchAbi,
    // 16
    pub isolation_tier: IsolationTier,
    // 17
    pub evidence_zones: Vec<EvidenceZone>,
    // 18
    pub coverage: BlockCoverage,
    // 19
    pub assumptions: Vec<AssumptionCode>,
    // 20
    pub verdict: Verdict,
}

impl AttestationPayload {
    /// Validate canonical invariants of the payload fields.
    pub fn validate(&self) -> Result<(), AttestError> {
        if self.schema_version != ATTESTATION_SCHEMA_VERSION {
            return Err(AttestError::UnsupportedSchemaVersion(self.schema_version));
        }
        if !self.coverage.is_valid() {
            return Err(AttestError::InvalidCoverage);
        }
        if self.evidence_zones.is_empty() {
            return Err(AttestError::EmptyEvidenceZones);
        }
        if self.evidence_zones.len() > MAX_EVIDENCE_ZONES {
            return Err(AttestError::SizeLimitExceeded);
        }
        for pair in self.evidence_zones.windows(2) {
            if pair[0] >= pair[1] {
                return Err(AttestError::UnsortedOrDuplicateZones);
            }
        }
        if self.assumptions.len() > MAX_ASSUMPTIONS {
            return Err(AttestError::SizeLimitExceeded);
        }
        for pair in self.assumptions.windows(2) {
            if pair[0] >= pair[1] {
                return Err(AttestError::UnsortedOrDuplicateAssumptions);
            }
        }
        Ok(())
    }

    /// Produce the canonical bytes signed by Ed25519:
    /// `b"lyse-attest-v1"` followed by length-prefixed binary encoding of all 20 fields in §7.1 order.
    pub fn encode_signing_bytes(&self) -> Result<Vec<u8>, AttestError> {
        self.validate()?;
        let mut body = Vec::with_capacity(512);

        // 1. schema_version
        body.extend_from_slice(&self.schema_version.to_le_bytes());
        // 2. key_id
        body.extend_from_slice(&self.key_id);
        // 3. nonce
        body.extend_from_slice(&self.nonce);
        // 4. binary_sha256
        body.extend_from_slice(self.binary_sha256.as_bytes());
        // 5. slice_id (length-prefixed canonical ASCII)
        let slice_str = self.slice_id.to_string();
        put_len_bytes(&mut body, slice_str.as_bytes())?;
        // 6. entry_va
        body.extend_from_slice(&self.entry_va.to_le_bytes());
        // 7. fn_content_hash
        body.push(self.fn_content_hash.alg as u8);
        body.extend_from_slice(self.fn_content_hash.hash.as_bytes());
        // 8. claim_hash
        body.extend_from_slice(self.claim_hash.as_bytes());
        // 9. verifier_image_hash
        body.extend_from_slice(self.verifier_image_hash.as_bytes());
        // 10. sleigh_spec_hash
        body.extend_from_slice(self.sleigh_spec_hash.as_bytes());
        // 11. check_spec_hash
        body.extend_from_slice(self.check_spec_hash.as_bytes());
        // 12. stub_spec_hash
        body.extend_from_slice(self.stub_spec_hash.as_bytes());
        // 13. input_domain_hash
        body.extend_from_slice(self.input_domain_hash.as_bytes());
        // 14. seed_commitment
        body.extend_from_slice(self.seed_commitment.as_bytes());
        // 15. target_arch_abi
        body.push(self.target_arch_abi.triple.as_u8());
        body.push(self.target_arch_abi.data_model.as_u8());
        // 16. isolation_tier
        body.push(self.isolation_tier.as_u8());
        // 17. evidence_zones (u32 count + items)
        body.extend_from_slice(&(self.evidence_zones.len() as u32).to_le_bytes());
        for &z in &self.evidence_zones {
            body.push(z.as_u8());
        }
        // 18. coverage
        body.extend_from_slice(&self.coverage.hit_blocks.to_le_bytes());
        body.extend_from_slice(&self.coverage.total_blocks.to_le_bytes());
        // 19. assumptions (u32 count + sorted u16 codes)
        body.extend_from_slice(&(self.assumptions.len() as u32).to_le_bytes());
        for &a in &self.assumptions {
            body.extend_from_slice(&a.as_u16().to_le_bytes());
        }
        // 20. verdict
        match self.verdict {
            Verdict::Pass => body.push(1),
            Verdict::Fail => body.push(2),
            Verdict::Inconclusive(reason) => {
                body.push(3);
                body.push(reason.as_u8());
            }
            Verdict::Unsupported => body.push(4),
        }

        let mut out = Vec::with_capacity(ATTESTATION_DOMAIN.len() + 4 + body.len());
        out.extend_from_slice(ATTESTATION_DOMAIN);
        let body_len = u32::try_from(body.len()).map_err(|_| AttestError::SizeLimitExceeded)?;
        out.extend_from_slice(&body_len.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decode and validate canonical signing bytes (`b"lyse-attest-v1" || len || payload`).
    pub fn decode_signing_bytes(bytes: &[u8]) -> Result<Self, AttestError> {
        let rest = bytes
            .strip_prefix(ATTESTATION_DOMAIN)
            .ok_or(AttestError::InvalidDomainPrefix)?;
        if rest.len() < 4 {
            return Err(AttestError::UnexpectedEof);
        }
        let body_len = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        let body = &rest[4..];
        if body.len() < body_len {
            return Err(AttestError::UnexpectedEof);
        }
        if body.len() > body_len {
            return Err(AttestError::TrailingBytes);
        }

        let mut r = SliceReader(body);

        // 1. schema_version
        let schema_version = r.u32()?;
        if schema_version != ATTESTATION_SCHEMA_VERSION {
            return Err(AttestError::UnsupportedSchemaVersion(schema_version));
        }
        // 2. key_id
        let key_id = r.fixed::<16>()?;
        // 3. nonce
        let nonce = r.fixed::<32>()?;
        // 4. binary_sha256
        let binary_sha256 = BinarySha256::from_bytes(r.fixed::<32>()?);
        // 5. slice_id
        let slice_bytes = r.len_bytes(64)?;
        let slice_str =
            core::str::from_utf8(slice_bytes).map_err(|_| AttestError::InvalidSliceId)?;
        let slice_id = slice_str
            .parse::<SliceId>()
            .map_err(|_| AttestError::InvalidSliceId)?;
        // 6. entry_va
        let entry_va = r.u64()?;
        // 7. fn_content_hash
        let alg = FnHashAlg::from_u8(r.u8()?).ok_or(AttestError::InvalidEnum)?;
        let hash = Sha256::from_bytes(r.fixed::<32>()?);
        let fn_content_hash = FnContentHash { alg, hash };
        // 8..14 hashes
        let claim_hash = Sha256::from_bytes(r.fixed::<32>()?);
        let verifier_image_hash = Sha256::from_bytes(r.fixed::<32>()?);
        let sleigh_spec_hash = Sha256::from_bytes(r.fixed::<32>()?);
        let check_spec_hash = Sha256::from_bytes(r.fixed::<32>()?);
        let stub_spec_hash = Sha256::from_bytes(r.fixed::<32>()?);
        let input_domain_hash = Sha256::from_bytes(r.fixed::<32>()?);
        let seed_commitment = Sha256::from_bytes(r.fixed::<32>()?);
        // 15. target_arch_abi
        let triple = TargetTriple::from_u8(r.u8()?).ok_or(AttestError::InvalidEnum)?;
        let data_model = DataModel::from_u8(r.u8()?).ok_or(AttestError::InvalidEnum)?;
        let target_arch_abi = TargetArchAbi { triple, data_model };
        // 16. isolation_tier
        let isolation_tier = IsolationTier::from_u8(r.u8()?).ok_or(AttestError::InvalidEnum)?;
        // 17. evidence_zones
        let zone_count = r.u32()? as usize;
        if zone_count > MAX_EVIDENCE_ZONES {
            return Err(AttestError::SizeLimitExceeded);
        }
        let mut evidence_zones = Vec::with_capacity(zone_count);
        for _ in 0..zone_count {
            let z = EvidenceZone::from_u8(r.u8()?).ok_or(AttestError::InvalidEnum)?;
            evidence_zones.push(z);
        }
        // 18. coverage
        let coverage = BlockCoverage {
            hit_blocks: r.u32()?,
            total_blocks: r.u32()?,
        };
        // 19. assumptions
        let assump_count = r.u32()? as usize;
        if assump_count > MAX_ASSUMPTIONS {
            return Err(AttestError::SizeLimitExceeded);
        }
        let mut assumptions = Vec::with_capacity(assump_count);
        for _ in 0..assump_count {
            let a = AssumptionCode::from_u16(r.u16()?).ok_or(AttestError::InvalidEnum)?;
            assumptions.push(a);
        }
        // 20. verdict
        let verdict = match r.u8()? {
            1 => Verdict::Pass,
            2 => Verdict::Fail,
            3 => {
                let reason =
                    InconclusiveReason::from_u8(r.u8()?).ok_or(AttestError::InvalidEnum)?;
                Verdict::Inconclusive(reason)
            }
            4 => Verdict::Unsupported,
            _ => return Err(AttestError::InvalidEnum),
        };

        if !r.0.is_empty() {
            return Err(AttestError::TrailingBytes);
        }

        let payload = Self {
            schema_version,
            key_id,
            nonce,
            binary_sha256,
            slice_id,
            entry_va,
            fn_content_hash,
            claim_hash,
            verifier_image_hash,
            sleigh_spec_hash,
            check_spec_hash,
            stub_spec_hash,
            input_domain_hash,
            seed_commitment,
            target_arch_abi,
            isolation_tier,
            evidence_zones,
            coverage,
            assumptions,
            verdict,
        };
        payload.validate()?;
        Ok(payload)
    }
}

fn put_len_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), AttestError> {
    let len = u32::try_from(bytes.len()).map_err(|_| AttestError::SizeLimitExceeded)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

struct SliceReader<'a>(&'a [u8]);

impl<'a> SliceReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], AttestError> {
        if self.0.len() < n {
            return Err(AttestError::UnexpectedEof);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, AttestError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, AttestError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, AttestError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, AttestError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], AttestError> {
        let b = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn len_bytes(&mut self, max_len: usize) -> Result<&'a [u8], AttestError> {
        let len = self.u32()? as usize;
        if len > max_len {
            return Err(AttestError::SizeLimitExceeded);
        }
        self.take(len)
    }
}

/// Stingy failure feedback (INV-ATT-5).
///
/// Carries ONLY the first diverging input bytes (formatted as hex for display),
/// the diverging [`ObservableKind`], and the target-side PC. Never carries
/// expected outputs, target observables, or the verification seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailFeedback {
    pub diverging_input: Vec<u8>,
    pub observable: ObservableKind,
    pub target_pc: u64,
}

impl FailFeedback {
    pub fn validate(&self) -> Result<(), AttestError> {
        if self.diverging_input.len() > MAX_FAIL_INPUT_BYTES {
            return Err(AttestError::InvalidFailFeedback);
        }
        Ok(())
    }

    pub fn diverging_input_hex(&self) -> String {
        hex_encode(&self.diverging_input)
    }
}

/// Host policy constants governing `check --mode equiv` pass conditions (§7.3, INV-ATT-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EquivPolicy {
    /// Minimum basic-block coverage in basis points (default `9000` = `0.90`).
    pub min_block_coverage_bps: u32,
    /// Minimum number of generated corpus cases executed (default `1024`).
    pub min_corpus_cases: u32,
}

impl Default for EquivPolicy {
    fn default() -> Self {
        Self {
            min_block_coverage_bps: DEFAULT_MIN_BLOCK_COVERAGE_BPS,
            min_corpus_cases: DEFAULT_MIN_CORPUS_CASES,
        }
    }
}

/// Typed numeric measurements reported by Zone 2B `w-verify` for INV-ATT-3 validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivMetrics {
    pub cases_run: u32,
    pub coverage: BlockCoverage,
    pub unsupported_insns: u32,
    pub fp_simd_insns: u32,
    pub unstubbed_calls: u32,
    pub budget_exhausted: bool,
    pub fn_hash_matched: bool,
    pub has_divergence: bool,
}

/// Recompute the final `equiv` verdict strictly from typed measurements (INV-ATT-3, §7.3).
///
/// Even if a compromised or buggy worker claims `Verdict::Pass`, `lyse-trustd`
/// downgrades it to `Inconclusive(...)` whenever coverage is below policy,
/// unsupported/FP/SIMD instructions were executed, or any other condition fails.
///
/// `Inconclusive(CompileError | RelocError)` is kept as reported: those runs execute
/// zero cases by construction, so the coverage check below would otherwise mask the
/// real cause as `LowCoverage`. Both are already non-passing, so keeping them never
/// elevates a verdict.
pub fn validate_equiv_verdict(
    claimed: Verdict,
    metrics: &EquivMetrics,
    policy: &EquivPolicy,
) -> Verdict {
    if claimed == Verdict::Unsupported {
        return Verdict::Unsupported;
    }
    if !metrics.fn_hash_matched {
        return Verdict::Inconclusive(InconclusiveReason::FnHashMismatch);
    }
    if metrics.has_divergence || claimed == Verdict::Fail {
        return Verdict::Fail;
    }
    if let Verdict::Inconclusive(
        reason @ (InconclusiveReason::CompileError | InconclusiveReason::RelocError),
    ) = claimed
    {
        return Verdict::Inconclusive(reason);
    }
    if metrics.unsupported_insns > 0 {
        return Verdict::Inconclusive(InconclusiveReason::UnsupportedInsn);
    }
    if metrics.fp_simd_insns > 0 {
        return Verdict::Inconclusive(InconclusiveReason::FpSimd);
    }
    if metrics.unstubbed_calls > 0 {
        return Verdict::Inconclusive(InconclusiveReason::UnstubbedCall);
    }
    if metrics.budget_exhausted {
        return Verdict::Inconclusive(InconclusiveReason::BudgetExhausted);
    }
    if !metrics
        .coverage
        .meets_threshold_bps(policy.min_block_coverage_bps)
        || metrics.cases_run < policy.min_corpus_cases
    {
        return Verdict::Inconclusive(InconclusiveReason::LowCoverage);
    }
    claimed
}

/// Derive the per-check `proptest` seed (§7.1):
/// `HMAC-SHA256(host_secret, "lyse-seed-v1" || nonce || claim_hash || check_spec_hash || input_domain_hash)`.
pub fn derive_check_seed(
    host_secret: &[u8],
    nonce: &[u8; 32],
    claim_hash: &Sha256,
    check_spec_hash: &Sha256,
    input_domain_hash: &Sha256,
) -> [u8; 32] {
    let mut mac = HmacSha256::new(host_secret);
    mac.update(SEED_DOMAIN);
    mac.update(nonce);
    mac.update(claim_hash.as_bytes());
    mac.update(check_spec_hash.as_bytes());
    mac.update(input_domain_hash.as_bytes());
    mac.finalize()
}

/// Compute `seed_commitment = SHA-256("lyse-seed-v1" || seed)` (§7.1).
pub fn compute_seed_commitment(seed: &[u8; 32]) -> Sha256 {
    let mut h = Sha256Hasher::new();
    h.update(SEED_DOMAIN);
    h.update(seed);
    Sha256(h.finalize())
}

/// Compute canonical `check_spec_hash` over check mode, observables, and policy constants (§7.1).
pub fn compute_check_spec_hash(
    mode: CheckMode,
    policy: &EquivPolicy,
    observables: &[ObservableKind],
) -> Sha256 {
    let mut sorted = observables.to_vec();
    sorted.sort();
    sorted.dedup();

    let mut h = Sha256Hasher::new();
    h.update(b"lyse-checkspec-v1");
    h.update(&[mode.as_u8()]);
    h.update(&policy.min_block_coverage_bps.to_le_bytes());
    h.update(&policy.min_corpus_cases.to_le_bytes());
    h.update(&(sorted.len() as u32).to_le_bytes());
    for obs in sorted {
        h.update(&[obs.as_u8()]);
    }
    Sha256(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload() -> AttestationPayload {
        let seed = derive_check_seed(
            b"host-secret-key",
            &[0x11; 32],
            &Sha256::digest(b"claim"),
            &Sha256::digest(b"checkspec"),
            &Sha256::digest(b"inputdom"),
        );
        AttestationPayload {
            schema_version: ATTESTATION_SCHEMA_VERSION,
            key_id: Sha256::digest(b"pubkey").key_id(),
            nonce: [0x11; 32],
            binary_sha256: BinarySha256::digest(b"binary"),
            slice_id: SliceId::MachO {
                cputype: 0x0100_000c,
                cpusubtype: 0,
            },
            entry_va: 0x0001_0000_4000,
            fn_content_hash: FnContentHash {
                alg: FnHashAlg::LyseFnHashV1,
                hash: Sha256::digest(b"fnhash"),
            },
            claim_hash: Sha256::digest(b"claim"),
            verifier_image_hash: Sha256::digest(b"vimg"),
            sleigh_spec_hash: Sha256::digest(b"sleigh"),
            check_spec_hash: Sha256::digest(b"checkspec"),
            stub_spec_hash: Sha256::digest(b"stubspec"),
            input_domain_hash: Sha256::digest(b"inputdom"),
            seed_commitment: compute_seed_commitment(&seed),
            target_arch_abi: TargetArchAbi {
                triple: TargetTriple::Arm64AppleDarwin,
                data_model: DataModel::Lp64,
            },
            isolation_tier: IsolationTier::MicrovmStrict,
            evidence_zones: vec![EvidenceZone::Zone2B],
            coverage: BlockCoverage {
                hit_blocks: 19,
                total_blocks: 20,
            },
            assumptions: vec![
                AssumptionCode::BoundedCorpus,
                AssumptionCode::NoFloatingPoint,
                AssumptionCode::NoSimd,
            ],
            verdict: Verdict::Pass,
        }
    }

    #[test]
    fn attestation_roundtrip_and_domain_prefix() {
        let payload = sample_payload();
        let encoded = payload.encode_signing_bytes().unwrap();
        assert!(encoded.starts_with(b"lyse-attest-v1"));
        let decoded = AttestationPayload::decode_signing_bytes(&encoded).unwrap();
        assert_eq!(decoded, payload);

        // Reject truncation, trailing byte, and corrupted domain
        assert_eq!(
            AttestationPayload::decode_signing_bytes(&encoded[..encoded.len() - 1]),
            Err(AttestError::UnexpectedEof)
        );
        let mut with_trailing = encoded.clone();
        with_trailing.push(0);
        assert_eq!(
            AttestationPayload::decode_signing_bytes(&with_trailing),
            Err(AttestError::TrailingBytes)
        );
        let mut bad_domain = encoded.clone();
        bad_domain[0] = b'X';
        assert_eq!(
            AttestationPayload::decode_signing_bytes(&bad_domain),
            Err(AttestError::InvalidDomainPrefix)
        );
    }

    #[test]
    fn inv_att_4_every_field_mutation_changes_signing_bytes() {
        let base = sample_payload();
        let base_bytes = base.encode_signing_bytes().unwrap();

        let mutations: Vec<AttestationPayload> = vec![
            // field 2: key_id
            {
                let mut p = base.clone();
                p.key_id[0] ^= 1;
                p
            },
            // field 3: nonce
            {
                let mut p = base.clone();
                p.nonce[31] ^= 1;
                p
            },
            // field 4: binary_sha256
            {
                let mut p = base.clone();
                p.binary_sha256 = BinarySha256::digest(b"other");
                p
            },
            // field 5: slice_id
            {
                let mut p = base.clone();
                p.slice_id = SliceId::Thin;
                p
            },
            // field 6: entry_va
            {
                let mut p = base.clone();
                p.entry_va += 4;
                p
            },
            // field 7: fn_content_hash
            {
                let mut p = base.clone();
                p.fn_content_hash.alg = FnHashAlg::RangeV1;
                p
            },
            // field 8: claim_hash
            {
                let mut p = base.clone();
                p.claim_hash = Sha256::digest(b"claim2");
                p
            },
            // field 9: verifier_image_hash
            {
                let mut p = base.clone();
                p.verifier_image_hash = Sha256::digest(b"vimg2");
                p
            },
            // field 10: sleigh_spec_hash
            {
                let mut p = base.clone();
                p.sleigh_spec_hash = Sha256::digest(b"sleigh2");
                p
            },
            // field 11: check_spec_hash
            {
                let mut p = base.clone();
                p.check_spec_hash = Sha256::digest(b"cs2");
                p
            },
            // field 12: stub_spec_hash
            {
                let mut p = base.clone();
                p.stub_spec_hash = Sha256::digest(b"ss2");
                p
            },
            // field 13: input_domain_hash
            {
                let mut p = base.clone();
                p.input_domain_hash = Sha256::digest(b"id2");
                p
            },
            // field 14: seed_commitment
            {
                let mut p = base.clone();
                p.seed_commitment = Sha256::digest(b"sc2");
                p
            },
            // field 15: target_arch_abi
            {
                let mut p = base.clone();
                p.target_arch_abi.data_model = DataModel::Llp64;
                p
            },
            // field 16: isolation_tier
            {
                let mut p = base.clone();
                p.isolation_tier = IsolationTier::ProcessJailedDegraded;
                p
            },
            // field 18: coverage
            {
                let mut p = base.clone();
                p.coverage.hit_blocks = 18;
                p
            },
            // field 19: assumptions
            {
                let mut p = base.clone();
                p.assumptions.push(AssumptionCode::SingleThreaded);
                p
            },
            // field 20: verdict
            {
                let mut p = base.clone();
                p.verdict = Verdict::Inconclusive(InconclusiveReason::LowCoverage);
                p
            },
        ];

        for (i, mutated) in mutations.iter().enumerate() {
            let bytes = mutated.encode_signing_bytes().unwrap();
            assert_ne!(
                bytes, base_bytes,
                "mutation #{i} did not alter signing bytes"
            );
        }
    }

    #[test]
    fn inv_att_3_recomputes_pass_conditions() {
        let policy = EquivPolicy::default();
        let good = EquivMetrics {
            cases_run: 1024,
            coverage: BlockCoverage {
                hit_blocks: 9,
                total_blocks: 10,
            },
            unsupported_insns: 0,
            fp_simd_insns: 0,
            unstubbed_calls: 0,
            budget_exhausted: false,
            fn_hash_matched: true,
            has_divergence: false,
        };
        assert_eq!(
            validate_equiv_verdict(Verdict::Pass, &good, &policy),
            Verdict::Pass
        );

        // Below 0.90 coverage -> Inconclusive(LowCoverage) even if worker claims Pass
        let mut low_cov = good.clone();
        low_cov.coverage = BlockCoverage {
            hit_blocks: 89,
            total_blocks: 100,
        };
        assert_eq!(
            validate_equiv_verdict(Verdict::Pass, &low_cov, &policy),
            Verdict::Inconclusive(InconclusiveReason::LowCoverage)
        );

        // Non-zero unsupported_insns -> Inconclusive(UnsupportedInsn)
        let mut unsup = good.clone();
        unsup.unsupported_insns = 1;
        assert_eq!(
            validate_equiv_verdict(Verdict::Pass, &unsup, &policy),
            Verdict::Inconclusive(InconclusiveReason::UnsupportedInsn)
        );

        // Non-zero fp_simd_insns -> Inconclusive(FpSimd)
        let mut fp = good.clone();
        fp.fp_simd_insns = 2;
        assert_eq!(
            validate_equiv_verdict(Verdict::Pass, &fp, &policy),
            Verdict::Inconclusive(InconclusiveReason::FpSimd)
        );

        // Fn hash mismatch -> Inconclusive(FnHashMismatch)
        let mut mismatch = good.clone();
        mismatch.fn_hash_matched = false;
        assert_eq!(
            validate_equiv_verdict(Verdict::Pass, &mismatch, &policy),
            Verdict::Inconclusive(InconclusiveReason::FnHashMismatch)
        );
    }

    #[test]
    fn inv_att_3_preserves_compile_and_reloc_errors_at_zero_coverage() {
        let policy = EquivPolicy::default();
        let nothing_ran = EquivMetrics {
            cases_run: 0,
            coverage: BlockCoverage {
                hit_blocks: 0,
                total_blocks: 12,
            },
            unsupported_insns: 0,
            fp_simd_insns: 0,
            unstubbed_calls: 0,
            budget_exhausted: false,
            fn_hash_matched: true,
            has_divergence: false,
        };
        let mut nothing_ran_no_blocks = nothing_ran.clone();
        nothing_ran_no_blocks.coverage = BlockCoverage {
            hit_blocks: 0,
            total_blocks: 0,
        };

        for metrics in [&nothing_ran, &nothing_ran_no_blocks] {
            for reason in [
                InconclusiveReason::CompileError,
                InconclusiveReason::RelocError,
            ] {
                assert_eq!(
                    validate_equiv_verdict(Verdict::Inconclusive(reason), metrics, &policy),
                    Verdict::Inconclusive(reason),
                    "{reason} must survive zero coverage"
                );
            }

            // A zero-coverage Pass is still downgraded to LowCoverage.
            assert_eq!(
                validate_equiv_verdict(Verdict::Pass, metrics, &policy),
                Verdict::Inconclusive(InconclusiveReason::LowCoverage)
            );
            // Other worker-reported reasons are still recomputed from metrics.
            assert_eq!(
                validate_equiv_verdict(
                    Verdict::Inconclusive(InconclusiveReason::BudgetExhausted),
                    metrics,
                    &policy
                ),
                Verdict::Inconclusive(InconclusiveReason::LowCoverage)
            );
        }

        // Stronger trusted findings still take precedence over the preserved reasons.
        let mut mismatch = nothing_ran.clone();
        mismatch.fn_hash_matched = false;
        assert_eq!(
            validate_equiv_verdict(
                Verdict::Inconclusive(InconclusiveReason::CompileError),
                &mismatch,
                &policy
            ),
            Verdict::Inconclusive(InconclusiveReason::FnHashMismatch)
        );
        let mut diverged = nothing_ran.clone();
        diverged.has_divergence = true;
        assert_eq!(
            validate_equiv_verdict(
                Verdict::Inconclusive(InconclusiveReason::RelocError),
                &diverged,
                &policy
            ),
            Verdict::Fail
        );
        assert_eq!(
            validate_equiv_verdict(Verdict::Unsupported, &nothing_ran, &policy),
            Verdict::Unsupported
        );
    }

    #[test]
    fn inconclusive_reason_tags_and_names_are_closed_and_stable() {
        let expected = [
            (InconclusiveReason::LowCoverage, 1u8, "low_coverage"),
            (InconclusiveReason::FpSimd, 2, "fp_simd"),
            (InconclusiveReason::UnsupportedInsn, 3, "unsupported_insn"),
            (InconclusiveReason::BudgetExhausted, 4, "budget_exhausted"),
            (InconclusiveReason::UnstubbedCall, 5, "unstubbed_call"),
            (InconclusiveReason::FnHashMismatch, 6, "fn_hash_mismatch"),
            (InconclusiveReason::CompileError, 7, "compile_error"),
            (InconclusiveReason::RelocError, 8, "reloc_error"),
        ];
        assert_eq!(expected.len(), InconclusiveReason::ALL.len());
        for (i, (reason, tag, name)) in expected.into_iter().enumerate() {
            assert_eq!(InconclusiveReason::ALL[i], reason);
            assert_eq!(reason.as_u8(), tag);
            assert_eq!(InconclusiveReason::from_u8(tag), Some(reason));
            assert_eq!(reason.as_str(), name);
            assert_eq!(reason.to_string(), name);
            assert_eq!(name.parse::<InconclusiveReason>(), Ok(reason));
        }
        assert_eq!(InconclusiveReason::from_u8(0), None);
        assert_eq!(InconclusiveReason::from_u8(9), None);

        // Every reason survives the signed attestation encoding.
        for reason in InconclusiveReason::ALL {
            let mut payload = sample_payload();
            payload.verdict = Verdict::Inconclusive(reason);
            let encoded = payload.encode_signing_bytes().unwrap();
            assert_eq!(
                AttestationPayload::decode_signing_bytes(&encoded).unwrap(),
                payload
            );
        }
        assert_eq!(
            "compile-error".parse::<InconclusiveReason>(),
            Err(AttestError::InvalidEnum)
        );
    }

    #[test]
    fn seed_derivation_and_commitment_are_deterministic() {
        let nonce = [0x42; 32];
        let c = Sha256::digest(b"c");
        let cs = Sha256::digest(b"cs");
        let id = Sha256::digest(b"id");

        let s1 = derive_check_seed(b"secret", &nonce, &c, &cs, &id);
        let s2 = derive_check_seed(b"secret", &nonce, &c, &cs, &id);
        let s3 = derive_check_seed(b"other-secret", &nonce, &c, &cs, &id);
        assert_eq!(s1, s2);
        assert_ne!(s1, s3);

        let comm1 = compute_seed_commitment(&s1);
        let comm2 = compute_seed_commitment(&s2);
        assert_eq!(comm1, comm2);
        assert_ne!(comm1.as_bytes(), &s1);
    }

    #[test]
    fn attestation_validation_rejects_bad_invariants() {
        let mut bad_ver = sample_payload();
        bad_ver.schema_version = 99;
        assert_eq!(
            bad_ver.encode_signing_bytes(),
            Err(AttestError::UnsupportedSchemaVersion(99))
        );

        let mut bad_cov = sample_payload();
        bad_cov.coverage = BlockCoverage {
            hit_blocks: 21,
            total_blocks: 20,
        };
        assert_eq!(
            bad_cov.encode_signing_bytes(),
            Err(AttestError::InvalidCoverage)
        );

        let mut empty_zones = sample_payload();
        empty_zones.evidence_zones.clear();
        assert_eq!(
            empty_zones.encode_signing_bytes(),
            Err(AttestError::EmptyEvidenceZones)
        );

        let mut unsorted_assump = sample_payload();
        unsorted_assump.assumptions = vec![AssumptionCode::NoSimd, AssumptionCode::BoundedCorpus];
        assert_eq!(
            unsorted_assump.encode_signing_bytes(),
            Err(AttestError::UnsortedOrDuplicateAssumptions)
        );

        // FailFeedback enforces INV-ATT-5 input cap
        let mut fb = FailFeedback {
            diverging_input: vec![0xab; MAX_FAIL_INPUT_BYTES + 1],
            observable: ObservableKind::OutBuffer,
            target_pc: 0x401000,
        };
        assert_eq!(fb.validate(), Err(AttestError::InvalidFailFeedback));
        fb.diverging_input.truncate(4);
        assert!(fb.validate().is_ok());
        assert_eq!(fb.diverging_input_hex(), "abababab");
    }
}
