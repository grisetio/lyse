#![forbid(unsafe_code)]

//! Closed binary wire protocol for the `w-smt` sidecar, built directly on
//! `lyse-proto` primitives (`ErrorCode`, `TypedError`, `SubmittableClaimTier`,
//! `WireError`, `MAX_FRAME_LEN`).
//!
//! Zero free-text strings exist anywhere in requests or responses (INV-RED-1,
//! INV-RED-2, INV-RED-5). Every solved verdict carries `SubmittableClaimTier::Evidenced`
//! and cannot represent `Verified` or `Human` (INV-3-1, INV-AUTH-1).

use std::io::{self, Read, Write};

use lyse_proto::claim::{ClaimTier, SubmittableClaimTier};
use lyse_proto::wire::{ErrorCode, MAX_FRAME_LEN, TypedError, WireError, WorkerResponse};

use crate::expr::{
    BoolExpr, BvBinaryOp, BvCmpOp, BvExpr, BvUnaryOp, BvVarDecl, MAX_ASSERTIONS, MAX_BOOL_ARITY,
    MAX_EXPR_DEPTH, MAX_VARS, SmtQuery,
};
use crate::smtlib::{BvAssignment, SmtStatus, UnknownReason};

/// Wire schema version for `w-smt` sidecar frames.
pub const WSMT_SCHEMA_VERSION: u8 = 1;
/// Hard cap for a single `w-smt` request or response frame (1 MiB, within `MAX_FRAME_LEN`).
pub const MAX_WSMT_FRAME_LEN: usize = 1024 * 1024;
/// Default wall-clock timeout per SMT query (ms).
pub const DEFAULT_TIMEOUT_MS: u32 = 5_000;
/// Maximum allowed wall-clock timeout per SMT query (ms).
pub const MAX_TIMEOUT_MS: u32 = 30_000;
/// Default memory cap passed to `z3 -memory:<mb>`.
pub const DEFAULT_MEMORY_MB: u32 = 256;
/// Maximum allowed memory cap passed to `z3 -memory:<mb>`.
pub const MAX_MEMORY_MB: u32 = 2048;

/// Closed request sent to `w-smt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtRequest {
    pub query: SmtQuery,
    pub timeout_ms: u32,
    pub memory_mb: u32,
    pub want_model: bool,
}

impl SmtRequest {
    pub fn new(query: SmtQuery) -> Self {
        Self {
            query,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            memory_mb: DEFAULT_MEMORY_MB,
            want_model: true,
        }
    }

    pub fn effective_timeout_ms(&self) -> u32 {
        if self.timeout_ms == 0 {
            DEFAULT_TIMEOUT_MS
        } else {
            self.timeout_ms.min(MAX_TIMEOUT_MS)
        }
    }

    pub fn effective_memory_mb(&self) -> u32 {
        if self.memory_mb == 0 {
            DEFAULT_MEMORY_MB
        } else {
            self.memory_mb.min(MAX_MEMORY_MB)
        }
    }
}

/// Closed verdict produced by `w-smt`.
///
/// Evidence from `w-smt` is strictly bounded to [`SubmittableClaimTier::Evidenced`]
/// and can never mint a `Verified` attestation (INV-3-1, INV-AUTH-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtVerdict {
    pub status: SmtStatus,
    pub unknown_reason: Option<UnknownReason>,
    pub model: Vec<BvAssignment>,
    pub elapsed_ms: u64,
    pub max_claim_tier: SubmittableClaimTier,
}

impl SmtVerdict {
    /// Returns the epistemic [`ClaimTier`] ceiling for this verdict (always `Evidenced`).
    pub const fn claim_tier_ceiling(&self) -> ClaimTier {
        self.max_claim_tier.into_claim_tier()
    }
}

/// Closed response returned by `w-smt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtResponse {
    Solved(SmtVerdict),
    Error(TypedError),
}

impl SmtResponse {
    /// Convert a sidecar error directly into a `lyse_proto::wire::WorkerResponse::Error`.
    pub const fn into_proto_worker_error(&self) -> Option<WorkerResponse> {
        match self {
            Self::Error(e) => Some(WorkerResponse::Error(*e)),
            Self::Solved(_) => None,
        }
    }
}

// ===========================================================================
// Hand-written closed binary codec (`#![forbid(unsafe_code)]`)
// ===========================================================================

struct Enc {
    buf: Vec<u8>,
}

impl Enc {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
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

    fn put_bv(&mut self, expr: &BvExpr, depth: usize) -> Result<(), WireError> {
        if depth >= MAX_EXPR_DEPTH {
            return Err(WireError::SizeLimitExceeded);
        }
        match expr {
            BvExpr::Const { value, width } => {
                self.put_u8(1);
                self.put_u64(*value);
                self.put_u8(*width);
            }
            BvExpr::Var { id, width } => {
                self.put_u8(2);
                self.put_u16(*id);
                self.put_u8(*width);
            }
            BvExpr::Unary { op, arg } => {
                self.put_u8(3);
                self.put_u8(op.as_u8());
                self.put_bv(arg, depth + 1)?;
            }
            BvExpr::Binary { op, lhs, rhs } => {
                self.put_u8(4);
                self.put_u8(op.as_u8());
                self.put_bv(lhs, depth + 1)?;
                self.put_bv(rhs, depth + 1)?;
            }
            BvExpr::Extract { high, low, arg } => {
                self.put_u8(5);
                self.put_u8(*high);
                self.put_u8(*low);
                self.put_bv(arg, depth + 1)?;
            }
            BvExpr::Concat { high, low } => {
                self.put_u8(6);
                self.put_bv(high, depth + 1)?;
                self.put_bv(low, depth + 1)?;
            }
            BvExpr::ZeroExtend { extra_bits, arg } => {
                self.put_u8(7);
                self.put_u8(*extra_bits);
                self.put_bv(arg, depth + 1)?;
            }
            BvExpr::SignExtend { extra_bits, arg } => {
                self.put_u8(8);
                self.put_u8(*extra_bits);
                self.put_bv(arg, depth + 1)?;
            }
            BvExpr::Ite {
                cond,
                then_br,
                else_br,
            } => {
                self.put_u8(9);
                self.put_bool_expr(cond, depth + 1)?;
                self.put_bv(then_br, depth + 1)?;
                self.put_bv(else_br, depth + 1)?;
            }
        }
        Ok(())
    }

    fn put_bool_expr(&mut self, expr: &BoolExpr, depth: usize) -> Result<(), WireError> {
        if depth >= MAX_EXPR_DEPTH {
            return Err(WireError::SizeLimitExceeded);
        }
        match expr {
            BoolExpr::Const(b) => {
                self.put_u8(1);
                self.put_bool(*b);
            }
            BoolExpr::Not(inner) => {
                self.put_u8(2);
                self.put_bool_expr(inner, depth + 1)?;
            }
            BoolExpr::And(items) => {
                if items.len() > MAX_BOOL_ARITY {
                    return Err(WireError::SizeLimitExceeded);
                }
                self.put_u8(3);
                self.put_u16(items.len() as u16);
                for item in items {
                    self.put_bool_expr(item, depth + 1)?;
                }
            }
            BoolExpr::Or(items) => {
                if items.len() > MAX_BOOL_ARITY {
                    return Err(WireError::SizeLimitExceeded);
                }
                self.put_u8(4);
                self.put_u16(items.len() as u16);
                for item in items {
                    self.put_bool_expr(item, depth + 1)?;
                }
            }
            BoolExpr::Xor(a, b) => {
                self.put_u8(5);
                self.put_bool_expr(a, depth + 1)?;
                self.put_bool_expr(b, depth + 1)?;
            }
            BoolExpr::Implies(a, b) => {
                self.put_u8(6);
                self.put_bool_expr(a, depth + 1)?;
                self.put_bool_expr(b, depth + 1)?;
            }
            BoolExpr::Cmp { op, lhs, rhs } => {
                self.put_u8(7);
                self.put_u8(op.as_u8());
                self.put_bv(lhs, depth + 1)?;
                self.put_bv(rhs, depth + 1)?;
            }
        }
        Ok(())
    }

    fn put_vars(&mut self, vars: &[BvVarDecl]) -> Result<(), WireError> {
        if vars.len() > MAX_VARS {
            return Err(WireError::SizeLimitExceeded);
        }
        self.put_u16(vars.len() as u16);
        for v in vars {
            self.put_u16(v.id);
            self.put_u8(v.width);
        }
        Ok(())
    }
}

struct Dec<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Dec<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).ok_or(WireError::UnexpectedEof)?;
        if end > self.buf.len() {
            return Err(WireError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn get_u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    fn get_bool(&mut self) -> Result<bool, WireError> {
        match self.get_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WireError::InvalidEnum),
        }
    }

    fn get_u16(&mut self) -> Result<u16, WireError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn get_u32(&mut self) -> Result<u32, WireError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn get_u64(&mut self) -> Result<u64, WireError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn finish(&self) -> Result<(), WireError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(WireError::TrailingBytes)
        }
    }

    fn get_vars(&mut self) -> Result<Vec<BvVarDecl>, WireError> {
        let count = usize::from(self.get_u16()?);
        if count > MAX_VARS {
            return Err(WireError::SizeLimitExceeded);
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let id = self.get_u16()?;
            let width = self.get_u8()?;
            out.push(BvVarDecl { id, width });
        }
        Ok(out)
    }

    fn get_bv(&mut self, depth: usize) -> Result<BvExpr, WireError> {
        if depth >= MAX_EXPR_DEPTH {
            return Err(WireError::SizeLimitExceeded);
        }
        match self.get_u8()? {
            1 => Ok(BvExpr::Const {
                value: self.get_u64()?,
                width: self.get_u8()?,
            }),
            2 => Ok(BvExpr::Var {
                id: self.get_u16()?,
                width: self.get_u8()?,
            }),
            3 => {
                let op = BvUnaryOp::from_u8(self.get_u8()?).ok_or(WireError::InvalidEnum)?;
                let arg = Box::new(self.get_bv(depth + 1)?);
                Ok(BvExpr::Unary { op, arg })
            }
            4 => {
                let op = BvBinaryOp::from_u8(self.get_u8()?).ok_or(WireError::InvalidEnum)?;
                let lhs = Box::new(self.get_bv(depth + 1)?);
                let rhs = Box::new(self.get_bv(depth + 1)?);
                Ok(BvExpr::Binary { op, lhs, rhs })
            }
            5 => {
                let high = self.get_u8()?;
                let low = self.get_u8()?;
                let arg = Box::new(self.get_bv(depth + 1)?);
                Ok(BvExpr::Extract { high, low, arg })
            }
            6 => {
                let high = Box::new(self.get_bv(depth + 1)?);
                let low = Box::new(self.get_bv(depth + 1)?);
                Ok(BvExpr::Concat { high, low })
            }
            7 => {
                let extra_bits = self.get_u8()?;
                let arg = Box::new(self.get_bv(depth + 1)?);
                Ok(BvExpr::ZeroExtend { extra_bits, arg })
            }
            8 => {
                let extra_bits = self.get_u8()?;
                let arg = Box::new(self.get_bv(depth + 1)?);
                Ok(BvExpr::SignExtend { extra_bits, arg })
            }
            9 => {
                let cond = Box::new(self.get_bool_expr(depth + 1)?);
                let then_br = Box::new(self.get_bv(depth + 1)?);
                let else_br = Box::new(self.get_bv(depth + 1)?);
                Ok(BvExpr::Ite {
                    cond,
                    then_br,
                    else_br,
                })
            }
            tag => Err(WireError::UnknownTag(tag)),
        }
    }

    fn get_bool_expr(&mut self, depth: usize) -> Result<BoolExpr, WireError> {
        if depth >= MAX_EXPR_DEPTH {
            return Err(WireError::SizeLimitExceeded);
        }
        match self.get_u8()? {
            1 => Ok(BoolExpr::Const(self.get_bool()?)),
            2 => Ok(BoolExpr::Not(Box::new(self.get_bool_expr(depth + 1)?))),
            3 => {
                let count = usize::from(self.get_u16()?);
                if count == 0 || count > MAX_BOOL_ARITY {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push(self.get_bool_expr(depth + 1)?);
                }
                Ok(BoolExpr::And(items))
            }
            4 => {
                let count = usize::from(self.get_u16()?);
                if count == 0 || count > MAX_BOOL_ARITY {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push(self.get_bool_expr(depth + 1)?);
                }
                Ok(BoolExpr::Or(items))
            }
            5 => {
                let a = Box::new(self.get_bool_expr(depth + 1)?);
                let b = Box::new(self.get_bool_expr(depth + 1)?);
                Ok(BoolExpr::Xor(a, b))
            }
            6 => {
                let a = Box::new(self.get_bool_expr(depth + 1)?);
                let b = Box::new(self.get_bool_expr(depth + 1)?);
                Ok(BoolExpr::Implies(a, b))
            }
            7 => {
                let op = BvCmpOp::from_u8(self.get_u8()?).ok_or(WireError::InvalidEnum)?;
                let lhs = Box::new(self.get_bv(depth + 1)?);
                let rhs = Box::new(self.get_bv(depth + 1)?);
                Ok(BoolExpr::Cmp { op, lhs, rhs })
            }
            tag => Err(WireError::UnknownTag(tag)),
        }
    }
}

impl SmtRequest {
    /// Encode as a length-prefixed frame `<u32_le len><payload>`.
    pub fn encode_frame(&self) -> Result<Vec<u8>, WireError> {
        let mut enc = Enc::new();
        enc.put_u32(0); // length placeholder
        enc.put_u8(WSMT_SCHEMA_VERSION);
        enc.put_u32(self.timeout_ms);
        enc.put_u32(self.memory_mb);
        enc.put_bool(self.want_model);

        match &self.query {
            SmtQuery::BvEquivalence {
                vars,
                preconditions,
                lhs,
                rhs,
            } => {
                enc.put_u8(1);
                enc.put_vars(vars)?;
                if preconditions.len() > MAX_ASSERTIONS {
                    return Err(WireError::SizeLimitExceeded);
                }
                enc.put_u16(preconditions.len() as u16);
                for p in preconditions {
                    enc.put_bool_expr(p, 0)?;
                }
                enc.put_bv(lhs, 0)?;
                enc.put_bv(rhs, 0)?;
            }
            SmtQuery::PathFeasibility { vars, constraints } => {
                enc.put_u8(2);
                enc.put_vars(vars)?;
                if constraints.len() > MAX_ASSERTIONS {
                    return Err(WireError::SizeLimitExceeded);
                }
                enc.put_u16(constraints.len() as u16);
                for c in constraints {
                    enc.put_bool_expr(c, 0)?;
                }
            }
        }

        let payload_len = enc.buf.len() - 4;
        if payload_len > MAX_WSMT_FRAME_LEN || payload_len > MAX_FRAME_LEN {
            return Err(WireError::SizeLimitExceeded);
        }
        enc.buf[..4].copy_from_slice(&(payload_len as u32).to_le_bytes());
        Ok(enc.buf)
    }

    /// Decode from `<u32_le len><payload>`, enforcing `max_len` and no trailing bytes.
    pub fn decode_frame(frame: &[u8], max_len: usize) -> Result<Self, WireError> {
        let payload = unwrap_frame(frame, max_len)?;
        Self::decode_payload(payload)
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, WireError> {
        let mut dec = Dec::new(payload);
        let ver = dec.get_u8()?;
        if ver != WSMT_SCHEMA_VERSION {
            return Err(WireError::InvalidEnum);
        }
        let timeout_ms = dec.get_u32()?;
        let memory_mb = dec.get_u32()?;
        let want_model = dec.get_bool()?;

        let query = match dec.get_u8()? {
            1 => {
                let vars = dec.get_vars()?;
                let pcount = usize::from(dec.get_u16()?);
                if pcount > MAX_ASSERTIONS {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut preconditions = Vec::with_capacity(pcount);
                for _ in 0..pcount {
                    preconditions.push(dec.get_bool_expr(0)?);
                }
                let lhs = dec.get_bv(0)?;
                let rhs = dec.get_bv(0)?;
                SmtQuery::BvEquivalence {
                    vars,
                    preconditions,
                    lhs,
                    rhs,
                }
            }
            2 => {
                let vars = dec.get_vars()?;
                let ccount = usize::from(dec.get_u16()?);
                if ccount > MAX_ASSERTIONS {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut constraints = Vec::with_capacity(ccount);
                for _ in 0..ccount {
                    constraints.push(dec.get_bool_expr(0)?);
                }
                SmtQuery::PathFeasibility { vars, constraints }
            }
            tag => return Err(WireError::UnknownTag(tag)),
        };

        dec.finish()?;
        Ok(Self {
            query,
            timeout_ms,
            memory_mb,
            want_model,
        })
    }
}

impl SmtResponse {
    /// Encode as a length-prefixed frame `<u32_le len><payload>`.
    pub fn encode_frame(&self) -> Result<Vec<u8>, WireError> {
        let mut enc = Enc::new();
        enc.put_u32(0); // length placeholder
        enc.put_u8(WSMT_SCHEMA_VERSION);

        match self {
            Self::Solved(v) => {
                enc.put_u8(1);
                enc.put_u8(v.status.as_u8());
                match v.unknown_reason {
                    Some(r) => {
                        enc.put_u8(1);
                        enc.put_u8(r.as_u8());
                    }
                    None => enc.put_u8(0),
                }
                if v.model.len() > MAX_VARS {
                    return Err(WireError::SizeLimitExceeded);
                }
                enc.put_u16(v.model.len() as u16);
                for a in &v.model {
                    enc.put_u16(a.var_id);
                    enc.put_u8(a.width);
                    enc.put_u64(a.value);
                }
                enc.put_u64(v.elapsed_ms);
                enc.put_u8(v.max_claim_tier.as_u8());
            }
            Self::Error(err) => {
                enc.put_u8(2);
                enc.put_u16(err.code.as_u16());
                enc.put_u64(err.detail);
            }
        }

        let payload_len = enc.buf.len() - 4;
        if payload_len > MAX_WSMT_FRAME_LEN || payload_len > MAX_FRAME_LEN {
            return Err(WireError::SizeLimitExceeded);
        }
        enc.buf[..4].copy_from_slice(&(payload_len as u32).to_le_bytes());
        Ok(enc.buf)
    }

    /// Decode from `<u32_le len><payload>`, enforcing `max_len`, tier cap, and no trailing bytes.
    pub fn decode_frame(frame: &[u8], max_len: usize) -> Result<Self, WireError> {
        let payload = unwrap_frame(frame, max_len)?;
        Self::decode_payload(payload)
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, WireError> {
        let mut dec = Dec::new(payload);
        let ver = dec.get_u8()?;
        if ver != WSMT_SCHEMA_VERSION {
            return Err(WireError::InvalidEnum);
        }

        let resp = match dec.get_u8()? {
            1 => {
                let status = SmtStatus::from_u8(dec.get_u8()?).ok_or(WireError::InvalidEnum)?;
                let unknown_reason = match dec.get_u8()? {
                    0 => None,
                    1 => Some(
                        UnknownReason::from_u8(dec.get_u8()?).ok_or(WireError::InvalidEnum)?,
                    ),
                    _ => return Err(WireError::InvalidEnum),
                };
                let mcount = usize::from(dec.get_u16()?);
                if mcount > MAX_VARS {
                    return Err(WireError::SizeLimitExceeded);
                }
                let mut model = Vec::with_capacity(mcount);
                for _ in 0..mcount {
                    let var_id = dec.get_u16()?;
                    let width = dec.get_u8()?;
                    if width == 0 || width > 64 {
                        return Err(WireError::InvalidField);
                    }
                    let value = dec.get_u64()?;
                    model.push(BvAssignment {
                        var_id,
                        width,
                        value,
                    });
                }
                let elapsed_ms = dec.get_u64()?;
                let raw_tier = dec.get_u8()?;
                // Reject any attempt to smuggle Verified (3) or Human (4) on wire (INV-3-1).
                let max_claim_tier =
                    SubmittableClaimTier::from_u8(raw_tier).ok_or(WireError::InvalidEnum)?;
                Self::Solved(SmtVerdict {
                    status,
                    unknown_reason,
                    model,
                    elapsed_ms,
                    max_claim_tier,
                })
            }
            2 => {
                let code = ErrorCode::from_u16(dec.get_u16()?).ok_or(WireError::InvalidEnum)?;
                let detail = dec.get_u64()?;
                Self::Error(TypedError::new(code, detail))
            }
            tag => return Err(WireError::UnknownTag(tag)),
        };

        dec.finish()?;
        Ok(resp)
    }
}

fn unwrap_frame(frame: &[u8], max_len: usize) -> Result<&[u8], WireError> {
    if frame.len() < 4 {
        return Err(WireError::UnexpectedEof);
    }
    let len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if len > max_len || len > MAX_WSMT_FRAME_LEN || len > MAX_FRAME_LEN {
        return Err(WireError::SizeLimitExceeded);
    }
    let payload = &frame[4..];
    if payload.len() < len {
        return Err(WireError::UnexpectedEof);
    }
    if payload.len() > len {
        return Err(WireError::TrailingBytes);
    }
    Ok(payload)
}

/// Read one length-prefixed request from `r`. Returns `Ok(None)` on clean EOF.
pub fn read_request<R: Read>(r: &mut R, max_len: usize) -> io::Result<Option<SmtRequest>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > max_len || len > MAX_WSMT_FRAME_LEN || len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            WireError::SizeLimitExceeded,
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    SmtRequest::decode_payload(&payload)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Write one length-prefixed response to `w`.
pub fn write_response<W: Write>(w: &mut W, resp: &SmtResponse) -> io::Result<()> {
    let frame = resp
        .encode_frame()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    w.write_all(&frame)?;
    w.flush()
}
