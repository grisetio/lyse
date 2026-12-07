//! Decode kernel ring-buffer records into closed [`TraceEvent`]s.
//!
//! A record is [`RAW_EVENT_SIZE`] bytes laid out as [`crate::layout::RawEvent`].
//! The decoder reads it field by field, little-endian, with bounds checks; it
//! never casts bytes to a struct. Everything the traced process controls
//! (payload bytes, the task name) leaves this module only as a hash:
//!
//! - payload bytes become `str@<user_ptr>#<hash>` ([`Handle`], §6.3) plus the
//!   full SHA-256 that names the bytes in the optional blob store;
//! - the task name (`comm`) becomes a 6-byte domain-separated hash
//!   ([`CommId`]), because it has no address to anchor a handle.
//!
//! Every event is capped at [`SubmittableClaimTier::Evidenced`]: a dynamic
//! trace is evidence, never a verified fact (§4.4, §5.7).

use lyse_proto::claim::SubmittableClaimTier;
use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;
use lyse_proto::id::Sha256;

use crate::layout::{
    ARG_COUNT, COMM_LEN, FLAG_COMM_VALID, FLAG_PAYLOAD_READ_FAILED, FLAG_PAYLOAD_TRUNCATED,
    KIND_KPROBE, KIND_KRETPROBE, KIND_SYSCALL_ENTER, KIND_SYSCALL_EXIT, KIND_UPROBE,
    KIND_URETPROBE, KNOWN_FLAGS, LAYOUT_VERSION, OFF_ARGS, OFF_COMM, OFF_FLAGS, OFF_IP, OFF_KIND,
    OFF_NR, OFF_PAYLOAD, OFF_PAYLOAD_LEN, OFF_PAYLOAD_PTR, OFF_PAYLOAD_REQ, OFF_PID, OFF_PROBE_ID,
    OFF_RESERVED, OFF_RET, OFF_SEQ, OFF_TID, OFF_TS, OFF_VERSION, PAYLOAD_CAP, RAW_EVENT_SIZE,
};
use crate::probe::{KernelProbe, TracePlan, UPROBE_ID_LIMIT};

/// Syscall numbers at or above this are rejected as malformed.
pub const MAX_SYSCALL_NR: u32 = 1024;
const COMM_DOMAIN: &[u8] = b"lyse/engine-ebpf/comm/v1\0";

/// Why a record was rejected. Closed and text-free.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    WrongSize,
    BadVersion,
    BadKind,
    BadFlags,
    ReservedSet,
    PayloadTooLong,
    UnknownProbe,
    BadSyscallNr,
}

/// Hash of a task name. Lets lyse tell processes apart without the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommId(pub [u8; 6]);

impl CommId {
    pub fn from_raw(comm: &[u8]) -> Self {
        let mut buf = Vec::with_capacity(COMM_DOMAIN.len() + comm.len());
        buf.extend_from_slice(COMM_DOMAIN);
        buf.extend_from_slice(comm);
        let d = sha256(&buf);
        let mut id = [0u8; 6];
        id.copy_from_slice(&d[..6]);
        Self(id)
    }
}

/// Captured target bytes, by reference only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadRef {
    /// `str@<user_ptr>#<sha256[..6]>` of the captured bytes.
    pub handle: Handle,
    /// Full SHA-256 of the captured bytes: the blob-store key.
    pub blob: Sha256,
    pub captured_len: u32,
    pub requested_len: u32,
    /// The capture rule asked for more than was copied.
    pub truncated: bool,
}

/// What fired. Numbers and closed enums only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    SyscallEnter {
        nr: u32,
    },
    SyscallExit {
        nr: u32,
        ret: i64,
    },
    Uprobe {
        probe_id: u32,
        entry_va: u64,
    },
    Uretprobe {
        probe_id: u32,
        entry_va: u64,
        ret: u64,
    },
    Kprobe {
        probe: KernelProbe,
    },
    Kretprobe {
        probe: KernelProbe,
        ret: u64,
    },
}

/// One closed Zone 3 trace event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceEvent {
    pub seq: u64,
    pub ts_ns: u64,
    pub pid: u32,
    pub tid: u32,
    pub kind: EventKind,
    /// Runtime instruction pointer at the probe (ASLR-relative to the run).
    pub runtime_ip: u64,
    pub args: [u64; ARG_COUNT],
    pub comm: Option<CommId>,
    pub payload: Option<PayloadRef>,
    /// The capture rule was set but reading user memory failed.
    pub payload_read_failed: bool,
    /// Always `Evidenced`: the type cannot express `Verified` or `Human`.
    pub tier: SubmittableClaimTier,
}

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&b[off..off + 4]);
    u32::from_le_bytes(a)
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

/// A decoded event and the captured bytes it refers to. The bytes stay in
/// this process; only the blob store (if any) may persist them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded<'a> {
    pub event: TraceEvent,
    pub payload: &'a [u8],
}

/// Decode one ring-buffer record against the plan that produced it.
pub fn decode<'a>(rec: &'a [u8], plan: &TracePlan) -> Result<Decoded<'a>, DecodeError> {
    if rec.len() != RAW_EVENT_SIZE {
        return Err(DecodeError::WrongSize);
    }
    if u16_at(rec, OFF_VERSION) != LAYOUT_VERSION {
        return Err(DecodeError::BadVersion);
    }
    let flags = u16_at(rec, OFF_FLAGS);
    if flags & !KNOWN_FLAGS != 0 {
        return Err(DecodeError::BadFlags);
    }
    if u16_at(rec, OFF_RESERVED) != 0 {
        return Err(DecodeError::ReservedSet);
    }
    let probe_id = u32_at(rec, OFF_PROBE_ID);
    let nr = u32_at(rec, OFF_NR);
    let ret = u64_at(rec, OFF_RET);
    let kind = match u16_at(rec, OFF_KIND) {
        KIND_SYSCALL_ENTER | KIND_SYSCALL_EXIT if !plan.syscalls => {
            return Err(DecodeError::UnknownProbe);
        }
        KIND_SYSCALL_ENTER | KIND_SYSCALL_EXIT if nr >= MAX_SYSCALL_NR => {
            return Err(DecodeError::BadSyscallNr);
        }
        KIND_SYSCALL_ENTER => EventKind::SyscallEnter { nr },
        KIND_SYSCALL_EXIT => EventKind::SyscallExit {
            nr,
            ret: ret as i64,
        },
        k @ (KIND_UPROBE | KIND_URETPROBE) => {
            if probe_id == 0 || probe_id >= UPROBE_ID_LIMIT {
                return Err(DecodeError::UnknownProbe);
            }
            let spec = plan.uprobe(probe_id).ok_or(DecodeError::UnknownProbe)?;
            if k == KIND_UPROBE {
                EventKind::Uprobe {
                    probe_id,
                    entry_va: spec.entry_va,
                }
            } else if spec.on_return {
                EventKind::Uretprobe {
                    probe_id,
                    entry_va: spec.entry_va,
                    ret,
                }
            } else {
                return Err(DecodeError::UnknownProbe);
            }
        }
        k @ (KIND_KPROBE | KIND_KRETPROBE) => {
            let probe = KernelProbe::from_probe_id(probe_id).ok_or(DecodeError::UnknownProbe)?;
            let spec = plan.has_kprobe(probe).ok_or(DecodeError::UnknownProbe)?;
            if k == KIND_KPROBE {
                EventKind::Kprobe { probe }
            } else if spec.on_return {
                EventKind::Kretprobe { probe, ret }
            } else {
                return Err(DecodeError::UnknownProbe);
            }
        }
        _ => return Err(DecodeError::BadKind),
    };

    let captured_len = u32_at(rec, OFF_PAYLOAD_LEN);
    if captured_len as usize > PAYLOAD_CAP {
        return Err(DecodeError::PayloadTooLong);
    }
    let requested_len = u32_at(rec, OFF_PAYLOAD_REQ);
    let payload_ptr = u64_at(rec, OFF_PAYLOAD_PTR);
    let bytes = &rec[OFF_PAYLOAD..OFF_PAYLOAD + captured_len as usize];
    let payload = (captured_len > 0).then(|| PayloadRef {
        handle: Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(payload_ptr), bytes),
        blob: Sha256::digest(bytes),
        captured_len,
        requested_len,
        truncated: flags & FLAG_PAYLOAD_TRUNCATED != 0 || requested_len > captured_len,
    });

    let comm = (flags & FLAG_COMM_VALID != 0).then(|| {
        let raw = &rec[OFF_COMM..OFF_COMM + COMM_LEN];
        let end = raw.iter().position(|b| *b == 0).unwrap_or(COMM_LEN);
        CommId::from_raw(&raw[..end])
    });

    let mut args = [0u64; ARG_COUNT];
    for (i, a) in args.iter_mut().enumerate() {
        *a = u64_at(rec, OFF_ARGS + 8 * i);
    }

    Ok(Decoded {
        event: TraceEvent {
            seq: u64_at(rec, OFF_SEQ),
            ts_ns: u64_at(rec, OFF_TS),
            pid: u32_at(rec, OFF_PID),
            tid: u32_at(rec, OFF_TID),
            kind,
            runtime_ip: u64_at(rec, OFF_IP),
            args,
            comm,
            payload,
            payload_read_failed: flags & FLAG_PAYLOAD_READ_FAILED != 0,
            tier: SubmittableClaimTier::Evidenced,
        },
        payload: bytes,
    })
}

/// Build a record in the kernel layout. Used by tests and by tooling that
/// replays captured rings; production records come from `kern/`.
#[derive(Debug, Clone)]
pub struct RawRecord {
    pub kind: u16,
    pub flags: u16,
    pub probe_id: u32,
    pub nr: u32,
    pub seq: u64,
    pub ts_ns: u64,
    pub pid: u32,
    pub tid: u32,
    pub ip: u64,
    pub args: [u64; ARG_COUNT],
    pub ret: u64,
    pub payload_ptr: u64,
    pub payload_req: u32,
    pub comm: Vec<u8>,
    pub payload: Vec<u8>,
}

impl RawRecord {
    pub fn new(kind: u16) -> Self {
        Self {
            kind,
            flags: 0,
            probe_id: 0,
            nr: 0,
            seq: 0,
            ts_ns: 0,
            pid: 0,
            tid: 0,
            ip: 0,
            args: [0; ARG_COUNT],
            ret: 0,
            payload_ptr: 0,
            payload_req: 0,
            comm: Vec::new(),
            payload: Vec::new(),
        }
    }

    /// Serialize. `comm` and `payload` are truncated to their fields.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![0u8; RAW_EVENT_SIZE];
        b[OFF_VERSION..OFF_VERSION + 2].copy_from_slice(&LAYOUT_VERSION.to_le_bytes());
        b[OFF_KIND..OFF_KIND + 2].copy_from_slice(&self.kind.to_le_bytes());
        b[OFF_FLAGS..OFF_FLAGS + 2].copy_from_slice(&self.flags.to_le_bytes());
        b[OFF_PROBE_ID..OFF_PROBE_ID + 4].copy_from_slice(&self.probe_id.to_le_bytes());
        b[OFF_NR..OFF_NR + 4].copy_from_slice(&self.nr.to_le_bytes());
        b[OFF_SEQ..OFF_SEQ + 8].copy_from_slice(&self.seq.to_le_bytes());
        b[OFF_TS..OFF_TS + 8].copy_from_slice(&self.ts_ns.to_le_bytes());
        b[OFF_PID..OFF_PID + 4].copy_from_slice(&self.pid.to_le_bytes());
        b[OFF_TID..OFF_TID + 4].copy_from_slice(&self.tid.to_le_bytes());
        b[OFF_IP..OFF_IP + 8].copy_from_slice(&self.ip.to_le_bytes());
        for (i, a) in self.args.iter().enumerate() {
            b[OFF_ARGS + 8 * i..OFF_ARGS + 8 * i + 8].copy_from_slice(&a.to_le_bytes());
        }
        b[OFF_RET..OFF_RET + 8].copy_from_slice(&self.ret.to_le_bytes());
        b[OFF_PAYLOAD_PTR..OFF_PAYLOAD_PTR + 8].copy_from_slice(&self.payload_ptr.to_le_bytes());
        let plen = self.payload.len().min(PAYLOAD_CAP);
        b[OFF_PAYLOAD_LEN..OFF_PAYLOAD_LEN + 4].copy_from_slice(&(plen as u32).to_le_bytes());
        b[OFF_PAYLOAD_REQ..OFF_PAYLOAD_REQ + 4].copy_from_slice(&self.payload_req.to_le_bytes());
        let clen = self.comm.len().min(COMM_LEN);
        b[OFF_COMM..OFF_COMM + clen].copy_from_slice(&self.comm[..clen]);
        b[OFF_PAYLOAD..OFF_PAYLOAD + plen].copy_from_slice(&self.payload[..plen]);
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::{Capture, KprobeSpec, UprobeSpec};

    fn plan() -> TracePlan {
        TracePlan {
            target_tgid: 7,
            uprobes: vec![UprobeSpec {
                id: 3,
                entry_va: 0x401000,
                file_offset: 0x1000,
                on_return: true,
                capture: Capture::UserCStr {
                    arg: 0,
                    max_len: 32,
                },
            }],
            kprobes: vec![KprobeSpec {
                probe: KernelProbe::OpenAt,
                on_return: false,
            }],
            syscalls: true,
            max_events: 10,
            max_secs: 1,
        }
    }

    #[test]
    fn uprobe_with_payload_and_comm() {
        let mut r = RawRecord::new(KIND_UPROBE);
        r.probe_id = 3;
        r.flags = FLAG_COMM_VALID;
        r.comm = b"target\0junk".to_vec();
        r.payload = b"hello".to_vec();
        r.payload_ptr = 0x7fff_0000;
        r.payload_req = 32;
        r.seq = 9;
        let bytes = r.to_bytes();
        let d = decode(&bytes, &plan()).unwrap();
        assert_eq!(
            d.event.kind,
            EventKind::Uprobe {
                probe_id: 3,
                entry_va: 0x401000
            }
        );
        assert_eq!(d.payload, b"hello");
        let p = d.event.payload.unwrap();
        assert_eq!(
            p.handle,
            Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(0x7fff_0000), b"hello")
        );
        assert_eq!(p.blob, Sha256::digest(b"hello"));
        assert!(p.truncated);
        assert_eq!(d.event.comm, Some(CommId::from_raw(b"target")));
        assert_eq!(d.event.tier, SubmittableClaimTier::Evidenced);
        assert_eq!(d.event.seq, 9);
    }

    #[test]
    fn syscall_and_kprobe_records() {
        let mut r = RawRecord::new(KIND_SYSCALL_EXIT);
        r.nr = 59;
        r.ret = (-2i64) as u64;
        let bytes = r.to_bytes();
        let d = decode(&bytes, &plan()).unwrap();
        assert_eq!(d.event.kind, EventKind::SyscallExit { nr: 59, ret: -2 });
        assert!(d.event.payload.is_none());
        assert!(d.event.comm.is_none());

        let mut r = RawRecord::new(KIND_KPROBE);
        r.probe_id = KernelProbe::OpenAt.probe_id();
        let bytes = r.to_bytes();
        let d = decode(&bytes, &plan()).unwrap();
        assert_eq!(
            d.event.kind,
            EventKind::Kprobe {
                probe: KernelProbe::OpenAt
            }
        );
    }

    #[test]
    fn malformed_records_are_rejected() {
        let p = plan();
        assert_eq!(decode(&[0u8; 10], &p), Err(DecodeError::WrongSize));

        let mut b = RawRecord::new(KIND_UPROBE).to_bytes();
        b[OFF_VERSION] = 9;
        assert_eq!(decode(&b, &p), Err(DecodeError::BadVersion));

        assert_eq!(
            decode(&RawRecord::new(99).to_bytes(), &p),
            Err(DecodeError::BadKind)
        );

        let mut r = RawRecord::new(KIND_SYSCALL_ENTER);
        r.flags = 0x8000;
        assert_eq!(decode(&r.to_bytes(), &p), Err(DecodeError::BadFlags));

        let mut b = RawRecord::new(KIND_SYSCALL_ENTER).to_bytes();
        b[OFF_RESERVED] = 1;
        assert_eq!(decode(&b, &p), Err(DecodeError::ReservedSet));

        let mut b = RawRecord::new(KIND_SYSCALL_ENTER).to_bytes();
        b[OFF_PAYLOAD_LEN..OFF_PAYLOAD_LEN + 4].copy_from_slice(&257u32.to_le_bytes());
        assert_eq!(decode(&b, &p), Err(DecodeError::PayloadTooLong));

        let mut r = RawRecord::new(KIND_UPROBE);
        r.probe_id = 4;
        assert_eq!(decode(&r.to_bytes(), &p), Err(DecodeError::UnknownProbe));

        let mut r = RawRecord::new(KIND_KRETPROBE);
        r.probe_id = KernelProbe::OpenAt.probe_id();
        assert_eq!(decode(&r.to_bytes(), &p), Err(DecodeError::UnknownProbe));

        let mut r = RawRecord::new(KIND_KPROBE);
        r.probe_id = KernelProbe::Exit.probe_id();
        assert_eq!(decode(&r.to_bytes(), &p), Err(DecodeError::UnknownProbe));

        let mut r = RawRecord::new(KIND_SYSCALL_ENTER);
        r.nr = MAX_SYSCALL_NR;
        assert_eq!(decode(&r.to_bytes(), &p), Err(DecodeError::BadSyscallNr));

        let mut q = plan();
        q.syscalls = false;
        assert_eq!(
            decode(&RawRecord::new(KIND_SYSCALL_ENTER).to_bytes(), &q),
            Err(DecodeError::UnknownProbe)
        );
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let p = plan();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..2000 {
            let mut b = vec![0u8; RAW_EVENT_SIZE];
            for x in b.iter_mut() {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *x = seed as u8;
            }
            b[OFF_VERSION..OFF_VERSION + 2].copy_from_slice(&LAYOUT_VERSION.to_le_bytes());
            let _ = decode(&b, &p);
        }
    }
}
