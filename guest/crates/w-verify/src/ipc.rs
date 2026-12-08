#![forbid(unsafe_code)]

//! Closed, length-prefixed binary IPC messages between the `w-verify` coordinator,
//! the seeded `harness` process, and the two isolated emulator processes
//! (`target-emu` and `candidate-emu`).
//!
//! All encoders and decoders are hand-written without `serde` and enforce strict
//! size bounds.

use std::io::{self, Read, Write};

use lyse_proto::attest::{
    AssumptionCode, BlockCoverage, DataModel, FailFeedback, InconclusiveReason, ObservableKind,
    TargetArchAbi, TargetTriple, Verdict,
};
use lyse_proto::claim::{DomainParamType, InputParamDomain, StubBehavior};

/// Maximum single IPC frame size (64 MiB — sufficient for segment images).
pub const MAX_IPC_FRAME: usize = 64 * 1024 * 1024;
const MAX_SEGMENTS: usize = 1024;
const MAX_STUBS: usize = 256;
const MAX_BLOCKS: usize = 262_144;
const MAX_PARAMS: usize = 64;
const MAX_BUF_LEN: usize = 128 * 1024;
const MAX_WRITTEN_PAGES: usize = 4096;
const MAX_STUB_CALLS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmuRole {
    Target = 1,
    Candidate = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedSegment {
    pub va: u64,
    pub mem_size: u64,
    pub data: Vec<u8>,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedStub {
    pub va: u64,
    pub arity: u8,
    pub behavior: StubBehavior,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmuInit {
    pub role: EmuRole,
    pub target_arch_abi: TargetArchAbi,
    pub sleigh_processors_dir: String,
    pub entry_va: u64,
    pub segments: Vec<MappedSegment>,
    pub stubs: Vec<LoadedStub>,
    /// Root function basic-block starts (coverage is counted on these only).
    pub target_blocks: Vec<u64>,
    /// `target-emu` closure: `[lo, hi)` ranges of in-binary code executed natively. Control that
    /// reaches any other address (import thunk, unresolved slot, unmapped memory) is an
    /// unstubbed call. Empty for `candidate-emu`.
    pub closure_code_ranges: Vec<(u64, u64)>,
    /// Maximum nesting of calls below the root (`target-emu`; 0 = unbounded). Deeper calls end
    /// the case as `BudgetExhausted`.
    pub max_call_depth: u32,
    pub input_param_types: Vec<DomainParamType>,
    pub insn_budget: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmuReady {
    Ok,
    Err(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConcreteParam {
    Int(u64),
    Buf(Option<Vec<u8>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseInput {
    pub params: Vec<ConcreteParam>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FaultKind {
    ReadFault = 1,
    WriteFault = 2,
    ExecFault = 3,
    DivByZero = 4,
    Trap = 5,
    OtherFault = 6,
}

impl FaultKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ReadFault),
            2 => Some(Self::WriteFault),
            3 => Some(Self::ExecFault),
            4 => Some(Self::DivByZero),
            5 => Some(Self::Trap),
            6 => Some(Self::OtherFault),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaseExecStatus {
    Ok,
    Fault { kind: FaultKind, pc: u64 },
    FpSimd { pc: u64 },
    UnsupportedInsn { pc: u64 },
    UnstubbedCall { pc: u64 },
    BudgetExhausted { pc: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubCall {
    pub stub_index: u32,
    pub args: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseTrace {
    pub status: CaseExecStatus,
    pub return_value: u64,
    pub out_buffers: Vec<Option<Vec<u8>>>,
    pub written_pages: Vec<(u64, [u8; 32])>,
    pub stub_calls: Vec<StubCall>,
    pub hit_blocks: Vec<u32>,
    pub last_pc: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessInit {
    pub seed: [u8; 32],
    pub input_domain: Vec<InputParamDomain>,
    pub max_cases: u32,
    pub min_block_coverage_bps: u32,
    pub total_blocks: u32,
    pub base_assumptions: Vec<AssumptionCode>,
    /// Greybox mutation dictionary: immediates and switch bounds of the root function's
    /// instructions (target code constants only, never target outputs; at most
    /// [`MAX_DICTIONARY`]).
    pub dictionary: Vec<u64>,
}

/// Maximum [`HarnessInit::dictionary`] length.
pub const MAX_DICTIONARY: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessResult {
    pub verdict: Verdict,
    pub coverage: BlockCoverage,
    pub cases_run: u32,
    pub unsupported_insns: u32,
    pub fp_simd_insns: u32,
    pub unstubbed_calls: u32,
    pub budget_exhausted: bool,
    pub fail_feedback: Option<FailFeedback>,
}

// ---------------------------------------------------------------------------
// Framing helpers
// ---------------------------------------------------------------------------

pub fn write_ipc_frame<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_IPC_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame exceeds cap",
        ));
    }
    w.write_all(&(payload.len() as u32).to_le_bytes())?;
    w.write_all(payload)?;
    w.flush()
}

pub fn read_ipc_frame<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_IPC_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame exceeds cap",
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

struct Enc(Vec<u8>);

impl Enc {
    fn new() -> Self {
        Self(Vec::with_capacity(256))
    }
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn bool(&mut self, v: bool) {
        self.0.push(u8::from(v));
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn raw(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.raw(b);
    }
    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
}

struct Dec<'a>(&'a [u8]);

impl<'a> Dec<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "ipc eof"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> io::Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "invalid bool")),
        }
    }
    fn u16(&mut self) -> io::Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> io::Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> io::Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    fn i64(&mut self) -> io::Result<i64> {
        Ok(self.u64()? as i64)
    }
    fn fixed32(&mut self) -> io::Result<[u8; 32]> {
        let b = self.take(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(b);
        Ok(out)
    }
    fn bytes(&mut self, cap: usize) -> io::Result<Vec<u8>> {
        let n = self.u32()? as usize;
        if n > cap {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ipc bytes over cap",
            ));
        }
        Ok(self.take(n)?.to_vec())
    }
    fn str(&mut self, cap: usize) -> io::Result<String> {
        let b = self.bytes(cap)?;
        String::from_utf8(b).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf8"))
    }
    fn finish(&self) -> io::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing ipc bytes",
            ))
        }
    }
}

fn inv(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

impl EmuInit {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.u8(self.role as u8);
        e.u8(self.target_arch_abi.triple.as_u8());
        e.u8(self.target_arch_abi.data_model.as_u8());
        e.str(&self.sleigh_processors_dir);
        e.u64(self.entry_va);

        e.u32(self.segments.len() as u32);
        for s in &self.segments {
            e.u64(s.va);
            e.u64(s.mem_size);
            e.bytes(&s.data);
            e.bool(s.read);
            e.bool(s.write);
            e.bool(s.exec);
        }

        e.u32(self.stubs.len() as u32);
        for st in &self.stubs {
            e.u64(st.va);
            e.u8(st.arity);
            match st.behavior {
                StubBehavior::ReturnConst(v) => {
                    e.u8(1);
                    e.u64(v);
                }
                StubBehavior::ReturnArg(i) => {
                    e.u8(2);
                    e.u8(i);
                }
                StubBehavior::PureHash => e.u8(3),
                StubBehavior::Trap => e.u8(4),
            }
        }

        e.u32(self.target_blocks.len() as u32);
        for &va in &self.target_blocks {
            e.u64(va);
        }
        e.u32(self.closure_code_ranges.len() as u32);
        for &(lo, hi) in &self.closure_code_ranges {
            e.u64(lo);
            e.u64(hi);
        }
        e.u32(self.max_call_depth);
        e.u32(self.input_param_types.len() as u32);
        for &t in &self.input_param_types {
            e.u8(t.as_u8());
        }
        e.u64(self.insn_budget);
        e.0
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        let mut d = Dec(data);
        let role = match d.u8()? {
            1 => EmuRole::Target,
            2 => EmuRole::Candidate,
            _ => return Err(inv("invalid role")),
        };
        let triple = TargetTriple::from_u8(d.u8()?).ok_or_else(|| inv("invalid triple"))?;
        let data_model = DataModel::from_u8(d.u8()?).ok_or_else(|| inv("invalid data_model"))?;
        let sleigh_processors_dir = d.str(4096)?;
        let entry_va = d.u64()?;

        let seg_count = d.u32()? as usize;
        if seg_count > MAX_SEGMENTS {
            return Err(inv("too many segments"));
        }
        let mut segments = Vec::with_capacity(seg_count);
        for _ in 0..seg_count {
            let va = d.u64()?;
            let mem_size = d.u64()?;
            let seg_data = d.bytes(32 * 1024 * 1024)?;
            let read = d.bool()?;
            let write = d.bool()?;
            let exec = d.bool()?;
            segments.push(MappedSegment {
                va,
                mem_size,
                data: seg_data,
                read,
                write,
                exec,
            });
        }

        let stub_count = d.u32()? as usize;
        if stub_count > MAX_STUBS {
            return Err(inv("too many stubs"));
        }
        let mut stubs = Vec::with_capacity(stub_count);
        for _ in 0..stub_count {
            let va = d.u64()?;
            let arity = d.u8()?;
            let behavior = match d.u8()? {
                1 => StubBehavior::ReturnConst(d.u64()?),
                2 => StubBehavior::ReturnArg(d.u8()?),
                3 => StubBehavior::PureHash,
                4 => StubBehavior::Trap,
                _ => return Err(inv("invalid stub behavior")),
            };
            stubs.push(LoadedStub {
                va,
                arity,
                behavior,
            });
        }

        let blk_count = d.u32()? as usize;
        if blk_count > MAX_BLOCKS {
            return Err(inv("too many blocks"));
        }
        let mut target_blocks = Vec::with_capacity(blk_count);
        for _ in 0..blk_count {
            target_blocks.push(d.u64()?);
        }

        let range_count = d.u32()? as usize;
        if range_count > MAX_BLOCKS {
            return Err(inv("too many ranges"));
        }
        let mut closure_code_ranges = Vec::with_capacity(range_count);
        for _ in 0..range_count {
            closure_code_ranges.push((d.u64()?, d.u64()?));
        }
        let max_call_depth = d.u32()?;

        let param_count = d.u32()? as usize;
        if param_count > MAX_PARAMS {
            return Err(inv("too many params"));
        }
        let mut input_param_types = Vec::with_capacity(param_count);
        for _ in 0..param_count {
            input_param_types
                .push(DomainParamType::from_u8(d.u8()?).ok_or_else(|| inv("invalid param type"))?);
        }
        let insn_budget = d.u64()?;
        d.finish()?;

        Ok(Self {
            role,
            target_arch_abi: TargetArchAbi { triple, data_model },
            sleigh_processors_dir,
            entry_va,
            segments,
            stubs,
            target_blocks,
            closure_code_ranges,
            max_call_depth,
            input_param_types,
            insn_budget,
        })
    }
}

impl EmuReady {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        match self {
            Self::Ok => e.u8(1),
            Self::Err(msg) => {
                e.u8(2);
                e.str(msg);
            }
        }
        e.0
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        let mut d = Dec(data);
        let res = match d.u8()? {
            1 => Self::Ok,
            2 => Self::Err(d.str(4096)?),
            _ => return Err(inv("invalid EmuReady tag")),
        };
        d.finish()?;
        Ok(res)
    }
}

impl CaseInput {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.u32(self.params.len() as u32);
        for p in &self.params {
            match p {
                ConcreteParam::Int(v) => {
                    e.u8(1);
                    e.u64(*v);
                }
                ConcreteParam::Buf(None) => e.u8(2),
                ConcreteParam::Buf(Some(b)) => {
                    e.u8(3);
                    e.bytes(b);
                }
            }
        }
        e.0
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        let mut d = Dec(data);
        let n = d.u32()? as usize;
        if n > MAX_PARAMS {
            return Err(inv("too many params"));
        }
        let mut params = Vec::with_capacity(n);
        for _ in 0..n {
            match d.u8()? {
                1 => params.push(ConcreteParam::Int(d.u64()?)),
                2 => params.push(ConcreteParam::Buf(None)),
                3 => params.push(ConcreteParam::Buf(Some(d.bytes(MAX_BUF_LEN)?))),
                _ => return Err(inv("invalid param tag")),
            }
        }
        d.finish()?;
        Ok(Self { params })
    }
}

impl CaseTrace {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        match self.status {
            CaseExecStatus::Ok => e.u8(1),
            CaseExecStatus::Fault { kind, pc } => {
                e.u8(2);
                e.u8(kind as u8);
                e.u64(pc);
            }
            CaseExecStatus::FpSimd { pc } => {
                e.u8(3);
                e.u64(pc);
            }
            CaseExecStatus::UnsupportedInsn { pc } => {
                e.u8(4);
                e.u64(pc);
            }
            CaseExecStatus::UnstubbedCall { pc } => {
                e.u8(5);
                e.u64(pc);
            }
            CaseExecStatus::BudgetExhausted { pc } => {
                e.u8(6);
                e.u64(pc);
            }
        }
        e.u64(self.return_value);

        e.u32(self.out_buffers.len() as u32);
        for ob in &self.out_buffers {
            match ob {
                None => e.u8(0),
                Some(b) => {
                    e.u8(1);
                    e.bytes(b);
                }
            }
        }

        e.u32(self.written_pages.len() as u32);
        for (va, digest) in &self.written_pages {
            e.u64(*va);
            e.raw(digest);
        }

        e.u32(self.stub_calls.len() as u32);
        for sc in &self.stub_calls {
            e.u32(sc.stub_index);
            e.u32(sc.args.len() as u32);
            for &a in &sc.args {
                e.u64(a);
            }
        }

        e.u32(self.hit_blocks.len() as u32);
        for &b in &self.hit_blocks {
            e.u32(b);
        }
        e.u64(self.last_pc);
        e.0
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        let mut d = Dec(data);
        let status = match d.u8()? {
            1 => CaseExecStatus::Ok,
            2 => {
                let kind = FaultKind::from_u8(d.u8()?).ok_or_else(|| inv("invalid fault kind"))?;
                let pc = d.u64()?;
                CaseExecStatus::Fault { kind, pc }
            }
            3 => CaseExecStatus::FpSimd { pc: d.u64()? },
            4 => CaseExecStatus::UnsupportedInsn { pc: d.u64()? },
            5 => CaseExecStatus::UnstubbedCall { pc: d.u64()? },
            6 => CaseExecStatus::BudgetExhausted { pc: d.u64()? },
            _ => return Err(inv("invalid status tag")),
        };
        let return_value = d.u64()?;

        let ob_count = d.u32()? as usize;
        if ob_count > MAX_PARAMS {
            return Err(inv("too many out_buffers"));
        }
        let mut out_buffers = Vec::with_capacity(ob_count);
        for _ in 0..ob_count {
            match d.u8()? {
                0 => out_buffers.push(None),
                1 => out_buffers.push(Some(d.bytes(MAX_BUF_LEN)?)),
                _ => return Err(inv("invalid out_buffer tag")),
            }
        }

        let wp_count = d.u32()? as usize;
        if wp_count > MAX_WRITTEN_PAGES {
            return Err(inv("too many written_pages"));
        }
        let mut written_pages = Vec::with_capacity(wp_count);
        for _ in 0..wp_count {
            let va = d.u64()?;
            let digest = d.fixed32()?;
            written_pages.push((va, digest));
        }

        let sc_count = d.u32()? as usize;
        if sc_count > MAX_STUB_CALLS {
            return Err(inv("too many stub calls"));
        }
        let mut stub_calls = Vec::with_capacity(sc_count);
        for _ in 0..sc_count {
            let stub_index = d.u32()?;
            let ac = d.u32()? as usize;
            if ac > MAX_PARAMS {
                return Err(inv("too many stub args"));
            }
            let mut args = Vec::with_capacity(ac);
            for _ in 0..ac {
                args.push(d.u64()?);
            }
            stub_calls.push(StubCall { stub_index, args });
        }

        let hb_count = d.u32()? as usize;
        if hb_count > MAX_BLOCKS {
            return Err(inv("too many hit blocks"));
        }
        let mut hit_blocks = Vec::with_capacity(hb_count);
        for _ in 0..hb_count {
            hit_blocks.push(d.u32()?);
        }
        let last_pc = d.u64()?;
        d.finish()?;

        Ok(Self {
            status,
            return_value,
            out_buffers,
            written_pages,
            stub_calls,
            hit_blocks,
            last_pc,
        })
    }
}

impl HarnessInit {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.raw(&self.seed);
        e.u32(self.input_domain.len() as u32);
        for p in &self.input_domain {
            e.u8(p.param_index);
            e.u8(p.param_type.as_u8());
            e.i64(p.min_val);
            e.i64(p.max_val);
            e.bool(p.allow_null);
            e.u32(p.boundary_values.len() as u32);
            for &bv in &p.boundary_values {
                e.i64(bv);
            }
        }
        e.u32(self.max_cases);
        e.u32(self.min_block_coverage_bps);
        e.u32(self.total_blocks);
        e.u32(self.base_assumptions.len() as u32);
        for &a in &self.base_assumptions {
            e.u16(a.as_u16());
        }
        e.u32(self.dictionary.len() as u32);
        for &v in &self.dictionary {
            e.u64(v);
        }
        e.0
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        let mut d = Dec(data);
        let seed = d.fixed32()?;
        let n = d.u32()? as usize;
        if n > MAX_PARAMS {
            return Err(inv("too many input_domain params"));
        }
        let mut input_domain = Vec::with_capacity(n);
        for _ in 0..n {
            let param_index = d.u8()?;
            let param_type =
                DomainParamType::from_u8(d.u8()?).ok_or_else(|| inv("invalid param_type"))?;
            let min_val = d.i64()?;
            let max_val = d.i64()?;
            let allow_null = d.bool()?;
            let bc = d.u32()? as usize;
            if bc > 64 {
                return Err(inv("too many boundary values"));
            }
            let mut boundary_values = Vec::with_capacity(bc);
            for _ in 0..bc {
                boundary_values.push(d.i64()?);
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
        let max_cases = d.u32()?;
        let min_block_coverage_bps = d.u32()?;
        let total_blocks = d.u32()?;
        let ac = d.u32()? as usize;
        if ac > 32 {
            return Err(inv("too many assumptions"));
        }
        let mut base_assumptions = Vec::with_capacity(ac);
        for _ in 0..ac {
            base_assumptions
                .push(AssumptionCode::from_u16(d.u16()?).ok_or_else(|| inv("invalid assumption"))?);
        }
        let dc = d.u32()? as usize;
        if dc > MAX_DICTIONARY {
            return Err(inv("dictionary too large"));
        }
        let mut dictionary = Vec::with_capacity(dc);
        for _ in 0..dc {
            dictionary.push(d.u64()?);
        }
        d.finish()?;

        Ok(Self {
            seed,
            input_domain,
            max_cases,
            min_block_coverage_bps,
            total_blocks,
            base_assumptions,
            dictionary,
        })
    }
}

impl HarnessResult {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        match self.verdict {
            Verdict::Pass => e.u8(1),
            Verdict::Fail => e.u8(2),
            Verdict::Inconclusive(r) => {
                e.u8(3);
                e.u8(r.as_u8());
            }
            Verdict::Unsupported => e.u8(4),
        }
        e.u32(self.coverage.hit_blocks);
        e.u32(self.coverage.total_blocks);
        e.u32(self.cases_run);
        e.u32(self.unsupported_insns);
        e.u32(self.fp_simd_insns);
        e.u32(self.unstubbed_calls);
        e.bool(self.budget_exhausted);
        match &self.fail_feedback {
            None => e.u8(0),
            Some(fb) => {
                e.u8(1);
                e.bytes(&fb.diverging_input);
                e.u8(fb.observable.as_u8());
                e.u64(fb.target_pc);
            }
        }
        e.0
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        let mut d = Dec(data);
        let verdict = match d.u8()? {
            1 => Verdict::Pass,
            2 => Verdict::Fail,
            3 => Verdict::Inconclusive(
                InconclusiveReason::from_u8(d.u8()?).ok_or_else(|| inv("invalid reason"))?,
            ),
            4 => Verdict::Unsupported,
            _ => return Err(inv("invalid verdict")),
        };
        let coverage = BlockCoverage {
            hit_blocks: d.u32()?,
            total_blocks: d.u32()?,
        };
        let cases_run = d.u32()?;
        let unsupported_insns = d.u32()?;
        let fp_simd_insns = d.u32()?;
        let unstubbed_calls = d.u32()?;
        let budget_exhausted = d.bool()?;
        let fail_feedback = match d.u8()? {
            0 => None,
            1 => {
                let diverging_input = d.bytes(lyse_proto::attest::MAX_FAIL_INPUT_BYTES)?;
                let observable =
                    ObservableKind::from_u8(d.u8()?).ok_or_else(|| inv("invalid observable"))?;
                let target_pc = d.u64()?;
                Some(FailFeedback {
                    diverging_input,
                    observable,
                    target_pc,
                })
            }
            _ => return Err(inv("invalid fail_feedback tag")),
        };
        d.finish()?;

        Ok(Self {
            verdict,
            coverage,
            cases_run,
            unsupported_insns,
            fp_simd_insns,
            unstubbed_calls,
            budget_exhausted,
            fail_feedback,
        })
    }
}
