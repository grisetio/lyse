#![forbid(unsafe_code)]

//! Capability matrix types, `caps.tsv` serialization, and Wave 1 matrix (§8.1, INV-CAP-1).

use core::fmt;
use core::str::FromStr;
use std::collections::BTreeMap;

/// Errors when parsing or validating a capability matrix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapsError {
    InvalidHeader,
    InvalidRowColumnCount(usize),
    InvalidHost(String),
    InvalidGuest(String),
    InvalidTarget(String),
    InvalidOperation(String),
    InvalidSupportLevel(String),
    InvalidDegradedReason(String),
    MissingConformanceTest,
    UnexpectedConformanceTest,
    MissingDegradedReasons,
    UnexpectedDegradedReasons,
    InvalidConformanceTestName(String),
    DuplicateKey,
}

impl fmt::Display for CapsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeader => f.write_str("invalid caps.tsv header"),
            Self::InvalidRowColumnCount(n) => {
                write!(f, "expected 7 tab-separated columns, got {n}")
            }
            Self::InvalidHost(s) => write!(f, "unknown host_os_isa: {s}"),
            Self::InvalidGuest(s) => write!(f, "unknown guest_os_isa: {s}"),
            Self::InvalidTarget(s) => write!(f, "unknown target_format_isa: {s}"),
            Self::InvalidOperation(s) => write!(f, "unknown operation: {s}"),
            Self::InvalidSupportLevel(s) => write!(f, "unknown support level: {s}"),
            Self::InvalidDegradedReason(s) => write!(f, "unknown degraded reason: {s}"),
            Self::MissingConformanceTest => {
                f.write_str("INV-CAP-1: supported/degraded cell requires a conformance test")
            }
            Self::UnexpectedConformanceTest => {
                f.write_str("unsupported cell must not declare a conformance test")
            }
            Self::MissingDegradedReasons => {
                f.write_str("degraded cell must declare at least one reason")
            }
            Self::UnexpectedDegradedReasons => {
                f.write_str("non-degraded cell must not carry degraded reasons")
            }
            Self::InvalidConformanceTestName(s) => write!(f, "invalid conformance test name: {s}"),
            Self::DuplicateKey => f.write_str("duplicate capability matrix key"),
        }
    }
}

impl std::error::Error for CapsError {}

/// Supported Wave 1 host OS/ISA pairs (§1.1, §8.1).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HostOsIsa {
    MacosArm64 = 1,
    LinuxArm64 = 2,
    LinuxX86_64 = 3,
}

impl HostOsIsa {
    pub const ALL: [Self; 3] = [Self::MacosArm64, Self::LinuxArm64, Self::LinuxX86_64];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MacosArm64 => "macos-arm64",
            Self::LinuxArm64 => "linux-arm64",
            Self::LinuxX86_64 => "linux-x86_64",
        }
    }

    pub const fn default_guest(self) -> GuestOsIsa {
        match self {
            Self::MacosArm64 | Self::LinuxArm64 => GuestOsIsa::LinuxArm64,
            Self::LinuxX86_64 => GuestOsIsa::LinuxX86_64,
        }
    }
}

impl fmt::Display for HostOsIsa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HostOsIsa {
    type Err = CapsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "macos-arm64" => Ok(Self::MacosArm64),
            "linux-arm64" => Ok(Self::LinuxArm64),
            "linux-x86_64" => Ok(Self::LinuxX86_64),
            _ => Err(CapsError::InvalidHost(s.to_string())),
        }
    }
}

/// Supported Wave 1 guest OS/ISA pairs (§8.1).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GuestOsIsa {
    LinuxArm64 = 1,
    LinuxX86_64 = 2,
}

impl GuestOsIsa {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxArm64 => "linux-arm64",
            Self::LinuxX86_64 => "linux-x86_64",
        }
    }
}

impl fmt::Display for GuestOsIsa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GuestOsIsa {
    type Err = CapsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "linux-arm64" => Ok(Self::LinuxArm64),
            "linux-x86_64" => Ok(Self::LinuxX86_64),
            _ => Err(CapsError::InvalidGuest(s.to_string())),
        }
    }
}

/// Target binary format and ISA (§8.1).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetFormatIsa {
    ElfX86_64 = 1,
    ElfAarch64 = 2,
    MachoX86_64 = 3,
    MachoArm64 = 4,
    MachoArm64e = 5,
    PeX86_64 = 6,
    Other = 7,
    /// Android application package container (ZIP). Embedded native slices are analyzed
    /// under their own native ISA rows.
    AndroidApk = 8,
    /// iOS application archive container (ZIP). Embedded Mach-O slices are analyzed under
    /// their own native ISA rows.
    IosIpa = 9,
    /// 32-bit x86 (i386) ELF.
    ElfX86 = 10,
    /// 32-bit Arm (A32/T32) ELF.
    ElfArm32 = 11,
    /// 32-bit x86 (i386) PE/COFF.
    PeX86 = 12,
    /// RV64 ELF.
    ElfRiscv64 = 13,
    /// RV32 ELF.
    ElfRiscv32 = 14,
    /// MIPS ELF (either endianness; the worker reads width and byte order from the header).
    ElfMips = 15,
}

impl TargetFormatIsa {
    pub const ALL: [Self; 15] = [
        Self::ElfX86_64,
        Self::ElfAarch64,
        Self::MachoX86_64,
        Self::MachoArm64,
        Self::MachoArm64e,
        Self::PeX86_64,
        Self::Other,
        Self::AndroidApk,
        Self::IosIpa,
        Self::ElfX86,
        Self::ElfArm32,
        Self::PeX86,
        Self::ElfRiscv64,
        Self::ElfRiscv32,
        Self::ElfMips,
    ];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ElfX86_64),
            2 => Some(Self::ElfAarch64),
            3 => Some(Self::MachoX86_64),
            4 => Some(Self::MachoArm64),
            5 => Some(Self::MachoArm64e),
            6 => Some(Self::PeX86_64),
            7 => Some(Self::Other),
            8 => Some(Self::AndroidApk),
            9 => Some(Self::IosIpa),
            10 => Some(Self::ElfX86),
            11 => Some(Self::ElfArm32),
            12 => Some(Self::PeX86),
            13 => Some(Self::ElfRiscv64),
            14 => Some(Self::ElfRiscv32),
            15 => Some(Self::ElfMips),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ElfX86_64 => "elf-x86_64",
            Self::ElfAarch64 => "elf-aarch64",
            Self::MachoX86_64 => "macho-x86_64",
            Self::MachoArm64 => "macho-arm64",
            Self::MachoArm64e => "macho-arm64e",
            Self::PeX86_64 => "pe-x86_64",
            Self::Other => "other",
            Self::AndroidApk => "android-apk",
            Self::IosIpa => "ios-ipa",
            Self::ElfX86 => "elf-x86",
            Self::ElfArm32 => "elf-arm32",
            Self::PeX86 => "pe-x86",
            Self::ElfRiscv64 => "elf-riscv64",
            Self::ElfRiscv32 => "elf-riscv32",
            Self::ElfMips => "elf-mips",
        }
    }
}

impl fmt::Display for TargetFormatIsa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TargetFormatIsa {
    type Err = CapsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "elf-x86_64" => Ok(Self::ElfX86_64),
            "elf-aarch64" => Ok(Self::ElfAarch64),
            "macho-x86_64" => Ok(Self::MachoX86_64),
            "macho-arm64" => Ok(Self::MachoArm64),
            "macho-arm64e" => Ok(Self::MachoArm64e),
            "pe-x86_64" => Ok(Self::PeX86_64),
            "other" => Ok(Self::Other),
            "android-apk" => Ok(Self::AndroidApk),
            "ios-ipa" => Ok(Self::IosIpa),
            "elf-x86" => Ok(Self::ElfX86),
            "elf-arm32" => Ok(Self::ElfArm32),
            "pe-x86" => Ok(Self::PeX86),
            "elf-riscv64" => Ok(Self::ElfRiscv64),
            "elf-riscv32" => Ok(Self::ElfRiscv32),
            "elf-mips" => Ok(Self::ElfMips),
            _ => Err(CapsError::InvalidTarget(s.to_string())),
        }
    }
}

/// Operation column in the capability matrix (§8.1).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Operation {
    Index = 1,
    Disasm = 2,
    DecompFast = 3,
    DecompDeep = 4,
    MechCheck = 5,
    CheckBytes = 6,
    CheckEquiv = 7,
    Run = 8,
    /// Pure-static SLEIGH symbolic lifting and stage-wise inversion of a transform
    /// (`w-sleigh` in Zone 2A). Never executes target code.
    SolveTransform = 9,
    /// Concrete SLEIGH p-code micro-emulation of one function (`w-sleigh` in Zone 2A).
    /// Off unless `lysed` is started with `--enable-eval` (or `LYSE_ENABLE_EVAL=1`).
    EvalFn = 10,
}

impl Operation {
    pub const ALL: [Self; 10] = [
        Self::Index,
        Self::Disasm,
        Self::DecompFast,
        Self::DecompDeep,
        Self::MechCheck,
        Self::CheckBytes,
        Self::CheckEquiv,
        Self::Run,
        Self::SolveTransform,
        Self::EvalFn,
    ];

    /// The Wave 1 operations: every one has an explicit cell in
    /// [`CapabilityMatrix::wave1_default`].
    pub const WAVE1: [Self; 8] = [
        Self::Index,
        Self::Disasm,
        Self::DecompFast,
        Self::DecompDeep,
        Self::MechCheck,
        Self::CheckBytes,
        Self::CheckEquiv,
        Self::Run,
    ];

    /// The Zone 2A `w-sleigh` operations, added by [`CapabilityMatrix::with_sleigh`].
    pub const SLEIGH: [Self; 2] = [Self::SolveTransform, Self::EvalFn];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Index),
            2 => Some(Self::Disasm),
            3 => Some(Self::DecompFast),
            4 => Some(Self::DecompDeep),
            5 => Some(Self::MechCheck),
            6 => Some(Self::CheckBytes),
            7 => Some(Self::CheckEquiv),
            8 => Some(Self::Run),
            9 => Some(Self::SolveTransform),
            10 => Some(Self::EvalFn),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Index => "index",
            Self::Disasm => "disasm",
            Self::DecompFast => "decomp-fast",
            Self::DecompDeep => "decomp-deep",
            Self::MechCheck => "mech-check",
            Self::CheckBytes => "check-bytes",
            Self::CheckEquiv => "check-equiv",
            Self::Run => "run",
            Self::SolveTransform => "solve-transform",
            Self::EvalFn => "eval-fn",
        }
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Operation {
    type Err = CapsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "index" => Ok(Self::Index),
            "disasm" => Ok(Self::Disasm),
            "decomp-fast" => Ok(Self::DecompFast),
            "decomp-deep" => Ok(Self::DecompDeep),
            "mech-check" => Ok(Self::MechCheck),
            "check-bytes" => Ok(Self::CheckBytes),
            "check-equiv" => Ok(Self::CheckEquiv),
            "run" => Ok(Self::Run),
            "solve-transform" => Ok(Self::SolveTransform),
            "eval-fn" => Ok(Self::EvalFn),
            _ => Err(CapsError::InvalidOperation(s.to_string())),
        }
    }
}

/// Cell support level (§8.1).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SupportLevel {
    Supported = 1,
    Degraded = 2,
    Unsupported = 3,
}

impl SupportLevel {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Supported),
            2 => Some(Self::Degraded),
            3 => Some(Self::Unsupported),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Degraded => "degraded",
            Self::Unsupported => "unsupported",
        }
    }
}

impl fmt::Display for SupportLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SupportLevel {
    type Err = CapsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "supported" => Ok(Self::Supported),
            "degraded" => Ok(Self::Degraded),
            "unsupported" => Ok(Self::Unsupported),
            _ => Err(CapsError::InvalidSupportLevel(s.to_string())),
        }
    }
}

/// Typed degradation reason attached to a `Degraded` capability cell (§8.1, INV-OUT-3).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DegradedReason {
    PacIgnored = 1,
    ConstOnly = 2,
    AbiSubset = 3,
    ProcessJailed = 4,
}

impl DegradedReason {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::PacIgnored),
            2 => Some(Self::ConstOnly),
            3 => Some(Self::AbiSubset),
            4 => Some(Self::ProcessJailed),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PacIgnored => "pac_ignored",
            Self::ConstOnly => "const_only",
            Self::AbiSubset => "abi_subset",
            Self::ProcessJailed => "process_jailed",
        }
    }
}

impl fmt::Display for DegradedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DegradedReason {
    type Err = CapsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pac_ignored" => Ok(Self::PacIgnored),
            "const_only" => Ok(Self::ConstOnly),
            "abi_subset" => Ok(Self::AbiSubset),
            "process_jailed" => Ok(Self::ProcessJailed),
            _ => Err(CapsError::InvalidDegradedReason(s.to_string())),
        }
    }
}

/// Lookup key `(host_os_isa, guest_os_isa, target_format_isa, operation)` (§8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapabilityKey {
    pub host: HostOsIsa,
    pub guest: GuestOsIsa,
    pub target: TargetFormatIsa,
    pub op: Operation,
}

/// Capability matrix cell enforcing INV-CAP-1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityCell {
    pub level: SupportLevel,
    pub reasons: Vec<DegradedReason>,
    pub conformance_test: Option<String>,
}

impl CapabilityCell {
    pub fn unsupported() -> Self {
        Self {
            level: SupportLevel::Unsupported,
            reasons: Vec::new(),
            conformance_test: None,
        }
    }

    pub fn supported(conformance_test: impl Into<String>) -> Self {
        Self {
            level: SupportLevel::Supported,
            reasons: Vec::new(),
            conformance_test: Some(conformance_test.into()),
        }
    }

    pub fn degraded(reasons: Vec<DegradedReason>, conformance_test: impl Into<String>) -> Self {
        Self {
            level: SupportLevel::Degraded,
            reasons,
            conformance_test: Some(conformance_test.into()),
        }
    }

    pub fn validate(&self) -> Result<(), CapsError> {
        match self.level {
            SupportLevel::Supported => {
                if !self.reasons.is_empty() {
                    return Err(CapsError::UnexpectedDegradedReasons);
                }
                let Some(ref test) = self.conformance_test else {
                    return Err(CapsError::MissingConformanceTest);
                };
                validate_test_name(test)?;
            }
            SupportLevel::Degraded => {
                if self.reasons.is_empty() {
                    return Err(CapsError::MissingDegradedReasons);
                }
                let Some(ref test) = self.conformance_test else {
                    return Err(CapsError::MissingConformanceTest);
                };
                validate_test_name(test)?;
            }
            SupportLevel::Unsupported => {
                if !self.reasons.is_empty() {
                    return Err(CapsError::UnexpectedDegradedReasons);
                }
                if self.conformance_test.is_some() {
                    return Err(CapsError::UnexpectedConformanceTest);
                }
            }
        }
        Ok(())
    }
}

fn validate_test_name(name: &str) -> Result<(), CapsError> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-'))
    {
        return Err(CapsError::InvalidConformanceTestName(name.to_string()));
    }
    Ok(())
}

const CAPS_TSV_HEADER: &str = "host\tguest\ttarget\toperation\tlevel\treasons\tconformance_test";

/// Effective capability matrix published in `pub/caps.tsv` (§8.1, INV-CAP-1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapabilityMatrix {
    cells: BTreeMap<CapabilityKey, CapabilityCell>,
}

impl CapabilityMatrix {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: CapabilityKey, cell: CapabilityCell) -> Result<(), CapsError> {
        cell.validate()?;
        self.cells.insert(key, cell);
        Ok(())
    }

    /// Look up a cell; any missing key defaults to `Unsupported` (INV-CAP-1).
    pub fn lookup(&self, key: CapabilityKey) -> CapabilityCell {
        self.cells
            .get(&key)
            .cloned()
            .unwrap_or_else(CapabilityCell::unsupported)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&CapabilityKey, &CapabilityCell)> {
        self.cells.iter()
    }

    pub fn len(&self) -> usize {
        self.cells.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }

    /// Return the planned capability matrix from §8.1 for all three supported
    /// host/guest pairs (`macos-arm64`/`linux-arm64`, `linux-arm64`/`linux-arm64`,
    /// `linux-x86_64`/`linux-x86_64`).
    ///
    /// Native rows: `elf-x86`, `elf-arm32`, and `pe-x86` match their 64-bit peers for
    /// `index`, `disasm`, `decomp-fast`, `decomp-deep`, and `mech-check`, while `check-bytes`
    /// and `check-equiv` are `unsupported` until 32-bit verifier triples exist. The embedded
    /// rows `elf-riscv64`, `elf-riscv32`, and `elf-mips` declare T0 (`index`), T1 (`disasm`),
    /// and T3 (`decomp-deep`) only: no T2 engine and no verification path covers them.
    pub fn wave1_default() -> Self {
        let mut matrix = Self::new();
        for host in HostOsIsa::ALL {
            let guest = host.default_guest();
            for target in TargetFormatIsa::ALL {
                for op in Operation::WAVE1 {
                    let key = CapabilityKey {
                        host,
                        guest,
                        target,
                        op,
                    };
                    let test_name = format!(
                        "conformance::{}::{}",
                        target.as_str().replace('-', "_"),
                        op.as_str().replace('-', "_")
                    );
                    let cell = match (target, op) {
                        // Mobile containers: only container indexing is supported. Embedded
                        // native slices are analyzed under their native ISA rows, and `run`
                        // stays unsupported until a mobile Zone 3 backend is provisioned.
                        (TargetFormatIsa::AndroidApk, Operation::Index) => {
                            CapabilityCell::supported("conformance::mobile_apk::index")
                        }
                        (TargetFormatIsa::IosIpa, Operation::Index) => {
                            CapabilityCell::supported("conformance::mobile_ipa::index")
                        }
                        (TargetFormatIsa::AndroidApk | TargetFormatIsa::IosIpa, _) => {
                            CapabilityCell::unsupported()
                        }
                        // `w-sleigh` cells come only from `with_sleigh`; `WAVE1` never
                        // reaches them.
                        (TargetFormatIsa::Other, _)
                        | (_, Operation::Run | Operation::SolveTransform | Operation::EvalFn) => {
                            CapabilityCell::unsupported()
                        }
                        (
                            TargetFormatIsa::ElfRiscv64
                            | TargetFormatIsa::ElfRiscv32
                            | TargetFormatIsa::ElfMips,
                            Operation::Index | Operation::Disasm | Operation::DecompDeep,
                        ) => CapabilityCell::supported(test_name),
                        (
                            TargetFormatIsa::ElfRiscv64
                            | TargetFormatIsa::ElfRiscv32
                            | TargetFormatIsa::ElfMips,
                            _,
                        ) => CapabilityCell::unsupported(),
                        (
                            TargetFormatIsa::ElfX86
                            | TargetFormatIsa::ElfArm32
                            | TargetFormatIsa::PeX86,
                            Operation::CheckBytes | Operation::CheckEquiv,
                        ) => CapabilityCell::unsupported(),
                        (TargetFormatIsa::MachoArm64e, Operation::CheckEquiv) => {
                            CapabilityCell::degraded(vec![DegradedReason::PacIgnored], test_name)
                        }
                        (TargetFormatIsa::PeX86_64, Operation::CheckBytes) => {
                            CapabilityCell::degraded(vec![DegradedReason::ConstOnly], test_name)
                        }
                        (TargetFormatIsa::PeX86_64, Operation::CheckEquiv) => {
                            CapabilityCell::degraded(vec![DegradedReason::AbiSubset], test_name)
                        }
                        _ => CapabilityCell::supported(test_name),
                    };
                    matrix
                        .insert(key, cell)
                        .expect("wave1_default cells satisfy INV-CAP-1");
                }
            }
        }
        matrix
    }

    /// Produce a copy of this matrix with `DegradedReason::ProcessJailed` applied to every
    /// non-unsupported cell for the Linux degraded tier (§5.8).
    pub fn with_process_jailed_degraded(&self) -> Self {
        let mut out = Self::new();
        for (&key, cell) in &self.cells {
            let updated = match cell.level {
                SupportLevel::Unsupported => cell.clone(),
                SupportLevel::Supported | SupportLevel::Degraded => {
                    let mut reasons = cell.reasons.clone();
                    if !reasons.contains(&DegradedReason::ProcessJailed) {
                        reasons.push(DegradedReason::ProcessJailed);
                        reasons.sort();
                    }
                    CapabilityCell {
                        level: SupportLevel::Degraded,
                        reasons,
                        conformance_test: cell.conformance_test.clone(),
                    }
                }
            };
            out.insert(key, updated)
                .expect("degraded cell satisfies INV-CAP-1");
        }
        out
    }

    /// Produce a copy of this matrix with the Zone 2A `w-sleigh` cells (§8.1, INV-CAP-1).
    ///
    /// Every `(host, guest, target)` row whose `mech-check` cell is not `unsupported` gets a
    /// `solve-transform` cell with the same level and degraded reasons, so a
    /// `process_jailed` tier stays degraded. `mech-check` is the source because both
    /// `w-sleigh` operations emulate target code under a calling convention, and
    /// `mech-check` is declared exactly on the targets that have an emulation ABI
    /// (`AbiKind::from_format_isa`). The disassembly-only rows `elf-riscv64`,
    /// `elf-riscv32`, and `elf-mips` have no ABI and so stay `unsupported`. With
    /// `enable_eval` the row also gets an `eval-fn` cell; without it `eval-fn` stays
    /// `unsupported`, so a strict static-only daemon never emulates target code.
    /// Containers and `other` have no `mech-check` cell and so never gain either
    /// operation. Other cells are unchanged.
    pub fn with_sleigh(&self, enable_eval: bool) -> Self {
        let mut out = self.clone();
        for (key, cell) in &self.cells {
            if key.op != Operation::MechCheck || cell.level == SupportLevel::Unsupported {
                continue;
            }
            for op in Operation::SLEIGH {
                if op == Operation::EvalFn && !enable_eval {
                    continue;
                }
                let test = format!(
                    "conformance::{}::{}",
                    key.target.as_str().replace('-', "_"),
                    op.as_str().replace('-', "_")
                );
                let sleigh_cell = CapabilityCell {
                    level: cell.level,
                    reasons: cell.reasons.clone(),
                    conformance_test: Some(test),
                };
                out.insert(CapabilityKey { op, ..*key }, sleigh_cell)
                    .expect("w-sleigh cells mirror a valid mech-check cell");
            }
        }
        out
    }

    /// Serialize to canonical `pub/caps.tsv`.
    pub fn to_tsv(&self) -> String {
        use core::fmt::Write as _;
        let mut out = String::new();
        out.push_str(CAPS_TSV_HEADER);
        out.push('\n');
        for (k, c) in &self.cells {
            let reasons = if c.reasons.is_empty() {
                "-".to_string()
            } else {
                c.reasons
                    .iter()
                    .map(|r| r.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let test = c.conformance_test.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                k.host, k.guest, k.target, k.op, c.level, reasons, test
            );
        }
        out
    }

    /// Parse `pub/caps.tsv`, strictly enforcing INV-CAP-1.
    pub fn from_tsv(input: &str) -> Result<Self, CapsError> {
        let mut lines = input.lines();
        let header = lines.next().ok_or(CapsError::InvalidHeader)?;
        if header != CAPS_TSV_HEADER {
            return Err(CapsError::InvalidHeader);
        }

        let mut matrix = Self::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() != 7 {
                return Err(CapsError::InvalidRowColumnCount(cols.len()));
            }
            let key = CapabilityKey {
                host: cols[0].parse()?,
                guest: cols[1].parse()?,
                target: cols[2].parse()?,
                op: cols[3].parse()?,
            };
            let level: SupportLevel = cols[4].parse()?;
            let reasons = if cols[5] == "-" {
                Vec::new()
            } else {
                let mut v = Vec::new();
                for r in cols[5].split(',') {
                    v.push(r.parse::<DegradedReason>()?);
                }
                v
            };
            let conformance_test = if cols[6] == "-" {
                None
            } else {
                Some(cols[6].to_string())
            };
            let cell = CapabilityCell {
                level,
                reasons,
                conformance_test,
            };
            cell.validate()?;
            if matrix.cells.contains_key(&key) {
                return Err(CapsError::DuplicateKey);
            }
            matrix.cells.insert(key, cell);
        }
        Ok(matrix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wave1_default_matches_section_8_1_and_roundtrips_tsv() {
        let m = CapabilityMatrix::wave1_default();
        assert_eq!(m.len(), 3 * 15 * 8);

        for host in HostOsIsa::ALL {
            let guest = host.default_guest();
            // elf-x86_64 check-equiv is supported
            let c1 = m.lookup(CapabilityKey {
                host,
                guest,
                target: TargetFormatIsa::ElfX86_64,
                op: Operation::CheckEquiv,
            });
            assert_eq!(c1.level, SupportLevel::Supported);
            assert!(c1.conformance_test.is_some());

            // macho-arm64e check-equiv is degraded(pac_ignored)
            let c2 = m.lookup(CapabilityKey {
                host,
                guest,
                target: TargetFormatIsa::MachoArm64e,
                op: Operation::CheckEquiv,
            });
            assert_eq!(c2.level, SupportLevel::Degraded);
            assert_eq!(c2.reasons, vec![DegradedReason::PacIgnored]);

            // pe-x86_64 check-bytes is degraded(const_only)
            let c3 = m.lookup(CapabilityKey {
                host,
                guest,
                target: TargetFormatIsa::PeX86_64,
                op: Operation::CheckBytes,
            });
            assert_eq!(c3.level, SupportLevel::Degraded);
            assert_eq!(c3.reasons, vec![DegradedReason::ConstOnly]);

            // pe-x86_64 check-equiv is degraded(abi_subset)
            let c4 = m.lookup(CapabilityKey {
                host,
                guest,
                target: TargetFormatIsa::PeX86_64,
                op: Operation::CheckEquiv,
            });
            assert_eq!(c4.level, SupportLevel::Degraded);
            assert_eq!(c4.reasons, vec![DegradedReason::AbiSubset]);

            // run is unsupported everywhere in Wave 1
            let c5 = m.lookup(CapabilityKey {
                host,
                guest,
                target: TargetFormatIsa::ElfX86_64,
                op: Operation::Run,
            });
            assert_eq!(c5.level, SupportLevel::Unsupported);

            // other is unsupported everywhere
            let c6 = m.lookup(CapabilityKey {
                host,
                guest,
                target: TargetFormatIsa::Other,
                op: Operation::Index,
            });
            assert_eq!(c6.level, SupportLevel::Unsupported);

            // mobile containers: index only, everything else unsupported
            for (target, test) in [
                (
                    TargetFormatIsa::AndroidApk,
                    "conformance::mobile_apk::index",
                ),
                (TargetFormatIsa::IosIpa, "conformance::mobile_ipa::index"),
            ] {
                for op in Operation::ALL {
                    let c = m.lookup(CapabilityKey {
                        host,
                        guest,
                        target,
                        op,
                    });
                    if op == Operation::Index {
                        assert_eq!(c, CapabilityCell::supported(test));
                    } else {
                        assert_eq!(c, CapabilityCell::unsupported(), "{target} {op}");
                    }
                }
            }
        }

        // per host: 6 64-bit native targets * 7 non-run ops, 3 32-bit native targets * 5 ops
        // (index, disasm, decomp-fast, decomp-deep, mech-check; check-bytes/equiv unsupported
        // until 32-bit target triples exist), 3 embedded targets * 3 ops (index, disasm,
        // decomp-deep), and 2 mobile index cells.
        let non_unsupported = m
            .iter()
            .filter(|(_, c)| c.level != SupportLevel::Unsupported)
            .count();
        assert_eq!(non_unsupported, 3 * (6 * 7 + 3 * 5 + 3 * 3 + 2));

        let tsv = m.to_tsv();
        let parsed = CapabilityMatrix::from_tsv(&tsv).unwrap();
        assert_eq!(parsed, m);
    }

    #[test]
    fn v3_native_rows_mirror_their_64_bit_peers() {
        let m = CapabilityMatrix::wave1_default();
        for host in HostOsIsa::ALL {
            let guest = host.default_guest();
            let cell = |target, op| {
                m.lookup(CapabilityKey {
                    host,
                    guest,
                    target,
                    op,
                })
            };
            for (narrow, wide) in [
                (TargetFormatIsa::ElfX86, TargetFormatIsa::ElfX86_64),
                (TargetFormatIsa::ElfArm32, TargetFormatIsa::ElfAarch64),
                (TargetFormatIsa::PeX86, TargetFormatIsa::PeX86_64),
            ] {
                for op in Operation::WAVE1 {
                    let n = cell(narrow, op);
                    if matches!(op, Operation::CheckBytes | Operation::CheckEquiv) {
                        assert_eq!(n.level, SupportLevel::Unsupported, "{narrow} {op}");
                        assert!(n.conformance_test.is_none(), "{narrow} {op}");
                        continue;
                    }
                    let w = cell(wide, op);
                    assert_eq!(n.level, w.level, "{narrow} {op}");
                    assert_eq!(n.reasons, w.reasons, "{narrow} {op}");
                    let expected_test = (op != Operation::Run).then(|| {
                        format!(
                            "conformance::{}::{}",
                            narrow.as_str().replace('-', "_"),
                            op.as_str().replace('-', "_")
                        )
                    });
                    assert_eq!(n.conformance_test, expected_test, "{narrow} {op}");
                }
            }
            for target in [
                TargetFormatIsa::ElfX86,
                TargetFormatIsa::ElfArm32,
                TargetFormatIsa::PeX86,
            ] {
                assert_eq!(
                    cell(target, Operation::CheckBytes).level,
                    SupportLevel::Unsupported
                );
                assert_eq!(
                    cell(target, Operation::CheckEquiv).level,
                    SupportLevel::Unsupported
                );
            }
            for op in [
                Operation::Index,
                Operation::Disasm,
                Operation::DecompFast,
                Operation::DecompDeep,
                Operation::MechCheck,
            ] {
                assert_eq!(
                    cell(TargetFormatIsa::PeX86, op).level,
                    SupportLevel::Supported
                );
            }
        }
    }

    #[test]
    fn v3_embedded_rows_declare_t0_t1_t3_only() {
        let m = CapabilityMatrix::wave1_default();
        for host in HostOsIsa::ALL {
            let guest = host.default_guest();
            for target in [
                TargetFormatIsa::ElfRiscv64,
                TargetFormatIsa::ElfRiscv32,
                TargetFormatIsa::ElfMips,
            ] {
                for op in Operation::ALL {
                    let c = m.lookup(CapabilityKey {
                        host,
                        guest,
                        target,
                        op,
                    });
                    if matches!(
                        op,
                        Operation::Index | Operation::Disasm | Operation::DecompDeep
                    ) {
                        assert_eq!(
                            c,
                            CapabilityCell::supported(format!(
                                "conformance::{}::{}",
                                target.as_str().replace('-', "_"),
                                op.as_str().replace('-', "_")
                            ))
                        );
                    } else {
                        assert_eq!(c, CapabilityCell::unsupported(), "{target} {op}");
                    }
                }
            }
        }
    }

    #[test]
    fn process_jailed_tier_covers_v3_rows_and_roundtrips_tsv() {
        let m = CapabilityMatrix::wave1_default().with_process_jailed_degraded();
        let c = m.lookup(CapabilityKey {
            host: HostOsIsa::LinuxX86_64,
            guest: GuestOsIsa::LinuxX86_64,
            target: TargetFormatIsa::PeX86,
            op: Operation::DecompFast,
        });
        assert_eq!(c.level, SupportLevel::Degraded);
        assert_eq!(c.reasons, vec![DegradedReason::ProcessJailed]);
        let c = m.lookup(CapabilityKey {
            host: HostOsIsa::LinuxX86_64,
            guest: GuestOsIsa::LinuxX86_64,
            target: TargetFormatIsa::PeX86,
            op: Operation::CheckEquiv,
        });
        assert_eq!(c, CapabilityCell::unsupported());
        let c = m.lookup(CapabilityKey {
            host: HostOsIsa::LinuxArm64,
            guest: GuestOsIsa::LinuxArm64,
            target: TargetFormatIsa::ElfMips,
            op: Operation::DecompFast,
        });
        assert_eq!(c, CapabilityCell::unsupported());
        assert_eq!(CapabilityMatrix::from_tsv(&m.to_tsv()).unwrap(), m);
    }

    #[test]
    fn target_format_isa_codes_and_strings_roundtrip() {
        assert_eq!(TargetFormatIsa::ALL.len(), 15);
        for (i, t) in TargetFormatIsa::ALL.into_iter().enumerate() {
            assert_eq!(t.as_u8() as usize, i + 1);
            assert_eq!(TargetFormatIsa::from_u8(t.as_u8()), Some(t));
            assert_eq!(t.as_str().parse::<TargetFormatIsa>(), Ok(t));
            assert_eq!(t.to_string(), t.as_str());
        }
        assert_eq!(TargetFormatIsa::AndroidApk.as_str(), "android-apk");
        assert_eq!(TargetFormatIsa::IosIpa.as_str(), "ios-ipa");
        // Frozen codes and names: existing 1..=9 never move, V3 rows are additive.
        for (t, code, name) in [
            (TargetFormatIsa::ElfX86_64, 1, "elf-x86_64"),
            (TargetFormatIsa::ElfAarch64, 2, "elf-aarch64"),
            (TargetFormatIsa::MachoX86_64, 3, "macho-x86_64"),
            (TargetFormatIsa::MachoArm64, 4, "macho-arm64"),
            (TargetFormatIsa::MachoArm64e, 5, "macho-arm64e"),
            (TargetFormatIsa::PeX86_64, 6, "pe-x86_64"),
            (TargetFormatIsa::Other, 7, "other"),
            (TargetFormatIsa::AndroidApk, 8, "android-apk"),
            (TargetFormatIsa::IosIpa, 9, "ios-ipa"),
            (TargetFormatIsa::ElfX86, 10, "elf-x86"),
            (TargetFormatIsa::ElfArm32, 11, "elf-arm32"),
            (TargetFormatIsa::PeX86, 12, "pe-x86"),
            (TargetFormatIsa::ElfRiscv64, 13, "elf-riscv64"),
            (TargetFormatIsa::ElfRiscv32, 14, "elf-riscv32"),
            (TargetFormatIsa::ElfMips, 15, "elf-mips"),
        ] {
            assert_eq!(t.as_u8(), code);
            assert_eq!(t.as_str(), name);
        }
        assert_eq!(TargetFormatIsa::from_u8(0), None);
        assert_eq!(TargetFormatIsa::from_u8(16), None);
        assert_eq!(TargetFormatIsa::from_u8(u8::MAX), None);
        for near_miss in [
            "elf-i386",
            "elf-x86-64",
            "elf-arm",
            "elf-riscv",
            "elf-mipsel",
            "pe-i386",
        ] {
            assert_eq!(
                near_miss.parse::<TargetFormatIsa>(),
                Err(CapsError::InvalidTarget(near_miss.to_string()))
            );
        }
        assert_eq!(
            "apk".parse::<TargetFormatIsa>(),
            Err(CapsError::InvalidTarget("apk".to_string()))
        );
    }

    #[test]
    fn operation_codes_and_strings_roundtrip() {
        for (i, op) in Operation::ALL.into_iter().enumerate() {
            assert_eq!(op.as_u8() as usize, i + 1);
            assert_eq!(Operation::from_u8(op.as_u8()), Some(op));
            assert_eq!(op.as_str().parse::<Operation>(), Ok(op));
        }
        assert_eq!(Operation::WAVE1[..], Operation::ALL[..8]);
        assert_eq!(Operation::SLEIGH[..], Operation::ALL[8..]);
        assert_eq!(Operation::SolveTransform.as_u8(), 9);
        assert_eq!(Operation::EvalFn.as_u8(), 10);
        assert_eq!(Operation::SolveTransform.as_str(), "solve-transform");
        assert_eq!(Operation::EvalFn.as_str(), "eval-fn");
        assert_eq!(Operation::from_u8(0), None);
        assert_eq!(Operation::from_u8(11), None);
        assert_eq!(
            "eval".parse::<Operation>(),
            Err(CapsError::InvalidOperation("eval".to_string()))
        );
    }

    #[test]
    fn wave1_default_has_no_sleigh_cells_and_unchanged_tsv() {
        let m = CapabilityMatrix::wave1_default();
        assert!(m.iter().all(|(k, _)| !Operation::SLEIGH.contains(&k.op)));
        assert!(!m.to_tsv().contains("solve-transform"));
        assert!(!m.to_tsv().contains("eval-fn"));
    }

    #[test]
    fn with_sleigh_mirrors_proven_mech_check_rows_and_gates_eval() {
        for (base, jailed) in [
            (CapabilityMatrix::wave1_default(), false),
            (
                CapabilityMatrix::wave1_default().with_process_jailed_degraded(),
                true,
            ),
        ] {
            let static_only = base.with_sleigh(false);
            let with_eval = base.with_sleigh(true);
            for host in HostOsIsa::ALL {
                let guest = host.default_guest();
                for target in TargetFormatIsa::ALL {
                    let key = |op| CapabilityKey {
                        host,
                        guest,
                        target,
                        op,
                    };
                    let mech = base.lookup(key(Operation::MechCheck));
                    let test = |op: Operation| {
                        format!(
                            "conformance::{}::{}",
                            target.as_str().replace('-', "_"),
                            op.as_str().replace('-', "_")
                        )
                    };
                    let solve = static_only.lookup(key(Operation::SolveTransform));
                    // Strict static-only: `eval-fn` stays unsupported everywhere.
                    assert_eq!(
                        static_only.lookup(key(Operation::EvalFn)),
                        CapabilityCell::unsupported()
                    );
                    if mech.level == SupportLevel::Unsupported {
                        assert_eq!(solve, CapabilityCell::unsupported(), "{target}");
                        assert_eq!(
                            with_eval.lookup(key(Operation::EvalFn)),
                            CapabilityCell::unsupported()
                        );
                        continue;
                    }
                    assert_eq!(solve.level, mech.level, "{target}");
                    assert_eq!(solve.reasons, mech.reasons, "{target}");
                    assert_eq!(
                        solve.reasons.contains(&DegradedReason::ProcessJailed),
                        jailed
                    );
                    assert_eq!(
                        solve.conformance_test,
                        Some(test(Operation::SolveTransform))
                    );
                    let eval = with_eval.lookup(key(Operation::EvalFn));
                    assert_eq!(eval.level, mech.level, "{target}");
                    assert_eq!(eval.conformance_test, Some(test(Operation::EvalFn)));
                    assert_eq!(with_eval.lookup(key(Operation::SolveTransform)), solve);
                }
                // Containers, `other`, and the disassembly-only rows with no emulation
                // ABI never gain a `w-sleigh` operation (INV-CAP-1).
                for target in [
                    TargetFormatIsa::AndroidApk,
                    TargetFormatIsa::IosIpa,
                    TargetFormatIsa::Other,
                    TargetFormatIsa::ElfRiscv64,
                    TargetFormatIsa::ElfRiscv32,
                    TargetFormatIsa::ElfMips,
                ] {
                    for op in Operation::SLEIGH {
                        let c = with_eval.lookup(CapabilityKey {
                            host,
                            guest,
                            target,
                            op,
                        });
                        assert_eq!(c, CapabilityCell::unsupported(), "{target} {op}");
                    }
                }
            }
            // 9 rows with an emulation ABI per host; every Wave 1 cell is untouched.
            let added = |m: &CapabilityMatrix| m.len() - base.len();
            assert_eq!(added(&static_only), 3 * 9);
            assert_eq!(added(&with_eval), 3 * 9 * 2);
            for (k, c) in base.iter() {
                assert_eq!(&with_eval.lookup(*k), c);
            }
            for m in [&static_only, &with_eval] {
                assert_eq!(&CapabilityMatrix::from_tsv(&m.to_tsv()).unwrap(), m);
            }
        }
        // An unproven tier (empty matrix) stays empty.
        assert!(CapabilityMatrix::new().with_sleigh(true).is_empty());
    }

    #[test]
    fn inv_cap_1_rejects_invalid_cells_and_tsv() {
        // Supported without conformance test must fail
        let bad = format!(
            "{CAPS_TSV_HEADER}\nmacos-arm64\tlinux-arm64\telf-x86_64\tindex\tsupported\t-\t-\n"
        );
        assert_eq!(
            CapabilityMatrix::from_tsv(&bad),
            Err(CapsError::MissingConformanceTest)
        );

        // Degraded without reason must fail
        let bad2 = format!(
            "{CAPS_TSV_HEADER}\nmacos-arm64\tlinux-arm64\telf-x86_64\tindex\tdegraded\t-\ttest_1\n"
        );
        assert_eq!(
            CapabilityMatrix::from_tsv(&bad2),
            Err(CapsError::MissingDegradedReasons)
        );

        // Unsupported with conformance test must fail
        let bad3 = format!(
            "{CAPS_TSV_HEADER}\nmacos-arm64\tlinux-arm64\telf-x86_64\trun\tunsupported\t-\ttest_1\n"
        );
        assert_eq!(
            CapabilityMatrix::from_tsv(&bad3),
            Err(CapsError::UnexpectedConformanceTest)
        );
    }
}
