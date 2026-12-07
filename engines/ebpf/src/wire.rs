//! Closed wire format for the trace collector (INV-RED-1).
//!
//! `lyse-proto` has no trace message types yet, and its `Encoder` primitives
//! are private, so this module defines the messages and a hand-written codec
//! in the same style: `<u32_le payload_len><payload>`, little-endian scalars,
//! one tag byte per enum. The decoder rejects unknown tags, out-of-range
//! enums, non-0/1 booleans, over-cap counts, and trailing bytes. Every field
//! is a number, a closed enum, a hash, or a [`Handle`]; no message can carry
//! free text.

use std::io::{self, Read, Write};

use lyse_proto::claim::SubmittableClaimTier;
use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::id::{Sha256, SliceSha256};
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::events::{CommId, EventKind, PayloadRef, TraceEvent};
use crate::layout::ARG_COUNT;
use crate::probe::{Capture, KernelProbe, KprobeSpec, MAX_PROBES, TracePlan, UprobeSpec};

/// Largest frame either side accepts.
pub const MAX_TRACE_FRAME: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    Eof,
    Trailing,
    BadTag,
    BadEnum,
    BadBool,
    TooMany,
    TooLarge,
}

/// Requests from the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceRequest {
    /// Run one scripted trace to completion (NG-5).
    Start {
        slice_sha256: SliceSha256,
        plan: TracePlan,
    },
}

/// Totals for a finished trace. Numbers only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TraceStats {
    pub events: u64,
    pub decode_errors: u64,
    /// Records past `max_events`.
    pub dropped: u64,
    /// Payloads that could not be written to the blob store.
    pub blob_errors: u64,
    pub hit_event_limit: bool,
    pub timed_out: bool,
    pub target_exited: bool,
}

/// Responses to the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceResponse {
    Started { probes: u16 },
    Event(Box<TraceEvent>),
    Done(TraceStats),
    Error(TypedError),
}

struct Enc(Vec<u8>);

impl Enc {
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
    fn bytes(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }

    fn handle(&mut self, h: &Handle) {
        self.u8(h.kind.as_u8());
        match h.loc {
            HandleLoc::Va(v) => {
                self.u8(1);
                self.u64(v);
            }
            HandleLoc::FileOff(v) => {
                self.u8(2);
                self.u64(v);
            }
            HandleLoc::ConstPool(v) => {
                self.u8(3);
                self.u32(v);
            }
            HandleLoc::UserStr(v) => {
                self.u8(4);
                self.u32(v);
            }
            HandleLoc::RoData(v) => {
                self.u8(5);
                self.u64(v);
            }
        }
        self.bytes(&h.hash6);
    }

    fn capture(&mut self, c: Capture) {
        match c {
            Capture::None => self.u8(0),
            Capture::UserBytes { arg, len } => {
                self.u8(1);
                self.u8(arg);
                self.u16(len);
            }
            Capture::UserCStr { arg, max_len } => {
                self.u8(2);
                self.u8(arg);
                self.u16(max_len);
            }
        }
    }

    fn plan(&mut self, p: &TracePlan) {
        self.u32(p.target_tgid);
        self.u32(p.uprobes.len() as u32);
        for u in &p.uprobes {
            self.u32(u.id);
            self.u64(u.entry_va);
            self.u64(u.file_offset);
            self.bool(u.on_return);
            self.capture(u.capture);
        }
        self.u32(p.kprobes.len() as u32);
        for k in &p.kprobes {
            self.u8(k.probe.as_u8());
            self.bool(k.on_return);
        }
        self.bool(p.syscalls);
        self.u32(p.max_events);
        self.u32(p.max_secs);
    }

    fn event(&mut self, e: &TraceEvent) {
        self.u64(e.seq);
        self.u64(e.ts_ns);
        self.u32(e.pid);
        self.u32(e.tid);
        match e.kind {
            EventKind::SyscallEnter { nr } => {
                self.u8(1);
                self.u32(nr);
            }
            EventKind::SyscallExit { nr, ret } => {
                self.u8(2);
                self.u32(nr);
                self.u64(ret as u64);
            }
            EventKind::Uprobe { probe_id, entry_va } => {
                self.u8(3);
                self.u32(probe_id);
                self.u64(entry_va);
            }
            EventKind::Uretprobe {
                probe_id,
                entry_va,
                ret,
            } => {
                self.u8(4);
                self.u32(probe_id);
                self.u64(entry_va);
                self.u64(ret);
            }
            EventKind::Kprobe { probe } => {
                self.u8(5);
                self.u8(probe.as_u8());
            }
            EventKind::Kretprobe { probe, ret } => {
                self.u8(6);
                self.u8(probe.as_u8());
                self.u64(ret);
            }
        }
        self.u64(e.runtime_ip);
        for a in e.args {
            self.u64(a);
        }
        match e.comm {
            None => self.u8(0),
            Some(c) => {
                self.u8(1);
                self.bytes(&c.0);
            }
        }
        match &e.payload {
            None => self.u8(0),
            Some(p) => {
                self.u8(1);
                self.handle(&p.handle);
                self.bytes(p.blob.as_bytes());
                self.u32(p.captured_len);
                self.u32(p.requested_len);
                self.bool(p.truncated);
            }
        }
        self.bool(e.payload_read_failed);
        self.u8(e.tier.as_u8());
    }
}

struct Dec<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Dec<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(n).ok_or(CodecError::Eof)?;
        let s = self.buf.get(self.pos..end).ok_or(CodecError::Eof)?;
        self.pos = end;
        Ok(s)
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> Result<bool, CodecError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CodecError::BadBool),
        }
    }
    fn u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::from_le_bytes(self.arr()?))
    }
    fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    fn u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    fn count(&mut self, cap: usize) -> Result<usize, CodecError> {
        let n = self.u32()? as usize;
        if n > cap {
            return Err(CodecError::TooMany);
        }
        Ok(n)
    }
    fn finish(self) -> Result<(), CodecError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(CodecError::Trailing)
        }
    }

    fn handle(&mut self) -> Result<Handle, CodecError> {
        let kind = HandleKind::from_u8(self.u8()?).ok_or(CodecError::BadEnum)?;
        let loc = match self.u8()? {
            1 => HandleLoc::Va(self.u64()?),
            2 => HandleLoc::FileOff(self.u64()?),
            3 => HandleLoc::ConstPool(self.u32()?),
            4 => HandleLoc::UserStr(self.u32()?),
            5 => HandleLoc::RoData(self.u64()?),
            _ => return Err(CodecError::BadTag),
        };
        Ok(Handle {
            kind,
            loc,
            hash6: self.arr()?,
        })
    }

    fn capture(&mut self) -> Result<Capture, CodecError> {
        Ok(match self.u8()? {
            0 => Capture::None,
            1 => Capture::UserBytes {
                arg: self.u8()?,
                len: self.u16()?,
            },
            2 => Capture::UserCStr {
                arg: self.u8()?,
                max_len: self.u16()?,
            },
            _ => return Err(CodecError::BadTag),
        })
    }

    fn probe(&mut self) -> Result<KernelProbe, CodecError> {
        KernelProbe::from_u8(self.u8()?).ok_or(CodecError::BadEnum)
    }

    fn plan(&mut self) -> Result<TracePlan, CodecError> {
        let target_tgid = self.u32()?;
        let n = self.count(MAX_PROBES)?;
        let mut uprobes = Vec::with_capacity(n);
        for _ in 0..n {
            uprobes.push(UprobeSpec {
                id: self.u32()?,
                entry_va: self.u64()?,
                file_offset: self.u64()?,
                on_return: self.bool()?,
                capture: self.capture()?,
            });
        }
        let n = self.count(MAX_PROBES)?;
        let mut kprobes = Vec::with_capacity(n);
        for _ in 0..n {
            kprobes.push(KprobeSpec {
                probe: self.probe()?,
                on_return: self.bool()?,
            });
        }
        Ok(TracePlan {
            target_tgid,
            uprobes,
            kprobes,
            syscalls: self.bool()?,
            max_events: self.u32()?,
            max_secs: self.u32()?,
        })
    }

    fn event(&mut self) -> Result<TraceEvent, CodecError> {
        let seq = self.u64()?;
        let ts_ns = self.u64()?;
        let pid = self.u32()?;
        let tid = self.u32()?;
        let kind = match self.u8()? {
            1 => EventKind::SyscallEnter { nr: self.u32()? },
            2 => EventKind::SyscallExit {
                nr: self.u32()?,
                ret: self.u64()? as i64,
            },
            3 => EventKind::Uprobe {
                probe_id: self.u32()?,
                entry_va: self.u64()?,
            },
            4 => EventKind::Uretprobe {
                probe_id: self.u32()?,
                entry_va: self.u64()?,
                ret: self.u64()?,
            },
            5 => EventKind::Kprobe {
                probe: self.probe()?,
            },
            6 => EventKind::Kretprobe {
                probe: self.probe()?,
                ret: self.u64()?,
            },
            _ => return Err(CodecError::BadTag),
        };
        let runtime_ip = self.u64()?;
        let mut args = [0u64; ARG_COUNT];
        for a in args.iter_mut() {
            *a = self.u64()?;
        }
        let comm = match self.u8()? {
            0 => None,
            1 => Some(CommId(self.arr()?)),
            _ => return Err(CodecError::BadTag),
        };
        let payload = match self.u8()? {
            0 => None,
            1 => Some(PayloadRef {
                handle: self.handle()?,
                blob: Sha256::from_bytes(self.arr()?),
                captured_len: self.u32()?,
                requested_len: self.u32()?,
                truncated: self.bool()?,
            }),
            _ => return Err(CodecError::BadTag),
        };
        let payload_read_failed = self.bool()?;
        // Structural cap: only Guess (1) and Evidenced (2) decode.
        let tier = SubmittableClaimTier::from_u8(self.u8()?).ok_or(CodecError::BadEnum)?;
        Ok(TraceEvent {
            seq,
            ts_ns,
            pid,
            tid,
            kind,
            runtime_ip,
            args,
            comm,
            payload,
            payload_read_failed,
            tier,
        })
    }
}

fn frame(body: Vec<u8>) -> Result<Vec<u8>, CodecError> {
    if body.len() > MAX_TRACE_FRAME {
        return Err(CodecError::TooLarge);
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend(body);
    Ok(out)
}

impl TraceRequest {
    pub fn encode_frame(&self) -> Result<Vec<u8>, CodecError> {
        let mut e = Enc(Vec::new());
        match self {
            Self::Start { slice_sha256, plan } => {
                if plan.uprobes.len() > MAX_PROBES || plan.kprobes.len() > MAX_PROBES {
                    return Err(CodecError::TooMany);
                }
                e.u8(1);
                e.bytes(slice_sha256.as_bytes());
                e.plan(plan);
            }
        }
        frame(e.0)
    }

    /// Decode a frame payload (without the length prefix).
    pub fn decode_payload(buf: &[u8]) -> Result<Self, CodecError> {
        let mut d = Dec { buf, pos: 0 };
        let msg = match d.u8()? {
            1 => Self::Start {
                slice_sha256: SliceSha256::from_bytes(d.arr()?),
                plan: d.plan()?,
            },
            _ => return Err(CodecError::BadTag),
        };
        d.finish()?;
        Ok(msg)
    }
}

impl TraceResponse {
    pub fn encode_frame(&self) -> Result<Vec<u8>, CodecError> {
        let mut e = Enc(Vec::new());
        match self {
            Self::Started { probes } => {
                e.u8(1);
                e.u16(*probes);
            }
            Self::Event(ev) => {
                e.u8(2);
                e.event(ev);
            }
            Self::Done(s) => {
                e.u8(3);
                e.u64(s.events);
                e.u64(s.decode_errors);
                e.u64(s.dropped);
                e.u64(s.blob_errors);
                e.bool(s.hit_event_limit);
                e.bool(s.timed_out);
                e.bool(s.target_exited);
            }
            Self::Error(t) => {
                e.u8(4);
                e.u16(t.code.as_u16());
                e.u64(t.detail);
            }
        }
        frame(e.0)
    }

    /// Decode a frame payload (without the length prefix).
    pub fn decode_payload(buf: &[u8]) -> Result<Self, CodecError> {
        let mut d = Dec { buf, pos: 0 };
        let msg = match d.u8()? {
            1 => Self::Started { probes: d.u16()? },
            2 => Self::Event(Box::new(d.event()?)),
            3 => Self::Done(TraceStats {
                events: d.u64()?,
                decode_errors: d.u64()?,
                dropped: d.u64()?,
                blob_errors: d.u64()?,
                hit_event_limit: d.bool()?,
                timed_out: d.bool()?,
                target_exited: d.bool()?,
            }),
            4 => Self::Error(TypedError::new(
                ErrorCode::from_u16(d.u16()?).ok_or(CodecError::BadEnum)?,
                d.u64()?,
            )),
            _ => return Err(CodecError::BadTag),
        };
        d.finish()?;
        Ok(msg)
    }
}

/// One inbound frame.
pub enum Inbound<T> {
    Msg(T),
    /// The payload was read in full but does not decode. Framing is intact.
    Malformed,
    /// The length prefix exceeds the cap. Framing is lost; the caller stops.
    Oversized,
    Eof,
}

/// Read one length-prefixed frame and decode it with `decode`.
pub fn read_inbound<R: Read, T>(
    input: &mut R,
    decode: fn(&[u8]) -> Result<T, CodecError>,
) -> io::Result<Inbound<T>> {
    let mut len_buf = [0u8; 4];
    match input.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(Inbound::Eof),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_TRACE_FRAME {
        return Ok(Inbound::Oversized);
    }
    let mut payload = vec![0u8; len];
    input.read_exact(&mut payload)?;
    Ok(match decode(&payload) {
        Ok(m) => Inbound::Msg(m),
        Err(_) => Inbound::Malformed,
    })
}

/// Write one response frame. A response that cannot be framed is replaced
/// by a typed error so the stream never carries a partial frame.
pub fn write_response<W: Write>(out: &mut W, resp: &TraceResponse) -> io::Result<()> {
    let bytes = match resp.encode_frame() {
        Ok(b) => b,
        Err(_) => TraceResponse::Error(TypedError::new(ErrorCode::SizeLimitExceeded, 0))
            .encode_frame()
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?,
    };
    out.write_all(&bytes)?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> TracePlan {
        TracePlan {
            target_tgid: 5,
            uprobes: vec![UprobeSpec {
                id: 1,
                entry_va: 0x401000,
                file_offset: 0x1000,
                on_return: true,
                capture: Capture::UserBytes { arg: 1, len: 16 },
            }],
            kprobes: vec![KprobeSpec {
                probe: KernelProbe::VfsWrite,
                on_return: true,
            }],
            syscalls: true,
            max_events: 100,
            max_secs: 5,
        }
    }

    fn event() -> TraceEvent {
        TraceEvent {
            seq: 1,
            ts_ns: 2,
            pid: 3,
            tid: 4,
            kind: EventKind::Uretprobe {
                probe_id: 1,
                entry_va: 0x401000,
                ret: 7,
            },
            runtime_ip: 0x5555_0000,
            args: [1, 2, 3, 4, 5, 6],
            comm: Some(CommId([1, 2, 3, 4, 5, 6])),
            payload: Some(PayloadRef {
                handle: Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(0x10), b"x"),
                blob: Sha256::digest(b"x"),
                captured_len: 1,
                requested_len: 16,
                truncated: true,
            }),
            payload_read_failed: false,
            tier: SubmittableClaimTier::Evidenced,
        }
    }

    fn payload(frame: &[u8]) -> &[u8] {
        &frame[4..]
    }

    #[test]
    fn round_trips() {
        let req = TraceRequest::Start {
            slice_sha256: SliceSha256::digest(b"s"),
            plan: plan(),
        };
        let f = req.encode_frame().unwrap();
        assert_eq!(TraceRequest::decode_payload(payload(&f)), Ok(req));

        for resp in [
            TraceResponse::Started { probes: 3 },
            TraceResponse::Event(Box::new(event())),
            TraceResponse::Done(TraceStats {
                events: 1,
                timed_out: true,
                ..TraceStats::default()
            }),
            TraceResponse::Error(TypedError::new(ErrorCode::TierUnavailable, 1)),
        ] {
            let f = resp.encode_frame().unwrap();
            assert_eq!(TraceResponse::decode_payload(payload(&f)), Ok(resp));
        }
    }

    #[test]
    fn decoder_rejects_verified_and_human_tiers() {
        let f = TraceResponse::Event(Box::new(event()))
            .encode_frame()
            .unwrap();
        let mut p = payload(&f).to_vec();
        let last = p.len() - 1;
        for bad in [0u8, 3, 4, 0xff] {
            p[last] = bad;
            assert_eq!(TraceResponse::decode_payload(&p), Err(CodecError::BadEnum));
        }
    }

    #[test]
    fn decoder_is_strict() {
        let f = TraceResponse::Started { probes: 1 }.encode_frame().unwrap();
        let mut p = payload(&f).to_vec();
        p.push(0);
        assert_eq!(TraceResponse::decode_payload(&p), Err(CodecError::Trailing));
        assert_eq!(TraceResponse::decode_payload(&[9]), Err(CodecError::BadTag));
        assert_eq!(TraceResponse::decode_payload(&[]), Err(CodecError::Eof));
        assert_eq!(
            TraceResponse::decode_payload(&[4, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0]),
            Err(CodecError::BadEnum)
        );

        let req = TraceRequest::Start {
            slice_sha256: SliceSha256::digest(b"s"),
            plan: plan(),
        };
        let f = req.encode_frame().unwrap();
        let mut p = payload(&f).to_vec();
        // Uprobe count lives right after tag (1) + slice (32) + tgid (4).
        p[37..41].copy_from_slice(&(MAX_PROBES as u32 + 1).to_le_bytes());
        assert_eq!(TraceRequest::decode_payload(&p), Err(CodecError::TooMany));

        let mut p = payload(&f).to_vec();
        // on_return bool of the first uprobe.
        p[41 + 4 + 8 + 8] = 2;
        assert_eq!(TraceRequest::decode_payload(&p), Err(CodecError::BadBool));
    }

    #[test]
    fn oversized_prefix_is_reported() {
        let mut input: &[u8] = &[0xff, 0xff, 0xff, 0xff, 1, 2, 3];
        assert!(matches!(
            read_inbound(&mut input, TraceRequest::decode_payload).unwrap(),
            Inbound::Oversized
        ));
    }
}
