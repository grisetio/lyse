//! Fixed-size ring-buffer record shared by the kernel programs (`kern/`) and
//! the user-space decoder ([`crate::events`]).
//!
//! This file is `no_std`-clean and has no dependencies, so `kern/src/main.rs`
//! includes it with `#[path = "../../src/layout.rs"]`. User space never casts
//! bytes to [`RawEvent`]: `events.rs` decodes the record field by field with
//! the offsets below, little-endian, bounds-checked.

#![allow(dead_code)]

/// Layout version in [`RawEvent::version`].
pub const LAYOUT_VERSION: u16 = 1;
/// Bytes of target data a probe may copy into one record.
pub const PAYLOAD_CAP: usize = 256;
/// Bytes of the task name (`TASK_COMM_LEN`).
pub const COMM_LEN: usize = 16;
/// Register arguments carried per record.
pub const ARG_COUNT: usize = 6;

/// `RawEvent::kind` values.
pub const KIND_SYSCALL_ENTER: u16 = 1;
pub const KIND_SYSCALL_EXIT: u16 = 2;
pub const KIND_UPROBE: u16 = 3;
pub const KIND_URETPROBE: u16 = 4;
pub const KIND_KPROBE: u16 = 5;
pub const KIND_KRETPROBE: u16 = 6;

/// `RawEvent::flags` bits.
pub const FLAG_PAYLOAD_TRUNCATED: u16 = 1 << 0;
pub const FLAG_COMM_VALID: u16 = 1 << 1;
pub const FLAG_PAYLOAD_READ_FAILED: u16 = 1 << 2;
pub const KNOWN_FLAGS: u16 = FLAG_PAYLOAD_TRUNCATED | FLAG_COMM_VALID | FLAG_PAYLOAD_READ_FAILED;

/// `CONFIG` array slots (values are `u64`).
pub const CONFIG_TARGET_TGID: u32 = 0;
pub const CONFIG_SLOTS: u32 = 4;

/// Capture modes packed into a `PROBES` map value.
pub const CAPTURE_NONE: u8 = 0;
/// Copy exactly `len` bytes from the user pointer in argument `arg`.
pub const CAPTURE_USER_BYTES: u8 = 1;
/// Copy a NUL-terminated user string from argument `arg`, at most `len` bytes.
pub const CAPTURE_USER_CSTR: u8 = 2;

/// Pack a capture rule into the `u64` value of the `PROBES` map:
/// bits 0..8 mode, 8..16 argument index, 16..32 byte length.
pub const fn pack_capture(mode: u8, arg: u8, len: u16) -> u64 {
    (mode as u64) | ((arg as u64) << 8) | ((len as u64) << 16)
}

pub const fn capture_mode(v: u64) -> u8 {
    (v & 0xff) as u8
}

pub const fn capture_arg(v: u64) -> u8 {
    ((v >> 8) & 0xff) as u8
}

pub const fn capture_len(v: u64) -> u16 {
    ((v >> 16) & 0xffff) as u16
}

/// One trace record. Field order gives natural alignment with no padding.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawEvent {
    pub version: u16,
    pub kind: u16,
    pub flags: u16,
    pub _reserved: u16,
    /// Uprobe attach cookie, `KernelProbe` id, or 0.
    pub probe_id: u32,
    /// Syscall number for syscall records, else 0.
    pub nr: u32,
    /// 0 from `kern/`. `w-ebpf` renumbers events in ring-buffer order,
    /// which is total because every program shares one ring.
    pub seq: u64,
    pub ts_ns: u64,
    pub pid: u32,
    pub tid: u32,
    /// Runtime instruction pointer at the probe.
    pub ip: u64,
    pub args: [u64; ARG_COUNT],
    pub ret: u64,
    /// User address the payload was copied from.
    pub payload_ptr: u64,
    /// Valid bytes in `payload`, at most `PAYLOAD_CAP`.
    pub payload_len: u32,
    /// Bytes the capture rule asked for.
    pub payload_req: u32,
    pub comm: [u8; COMM_LEN],
    pub payload: [u8; PAYLOAD_CAP],
}

pub const OFF_VERSION: usize = 0;
pub const OFF_KIND: usize = 2;
pub const OFF_FLAGS: usize = 4;
pub const OFF_RESERVED: usize = 6;
pub const OFF_PROBE_ID: usize = 8;
pub const OFF_NR: usize = 12;
pub const OFF_SEQ: usize = 16;
pub const OFF_TS: usize = 24;
pub const OFF_PID: usize = 32;
pub const OFF_TID: usize = 36;
pub const OFF_IP: usize = 40;
pub const OFF_ARGS: usize = 48;
pub const OFF_RET: usize = OFF_ARGS + 8 * ARG_COUNT;
pub const OFF_PAYLOAD_PTR: usize = OFF_RET + 8;
pub const OFF_PAYLOAD_LEN: usize = OFF_PAYLOAD_PTR + 8;
pub const OFF_PAYLOAD_REQ: usize = OFF_PAYLOAD_LEN + 4;
pub const OFF_COMM: usize = OFF_PAYLOAD_REQ + 4;
pub const OFF_PAYLOAD: usize = OFF_COMM + COMM_LEN;
pub const RAW_EVENT_SIZE: usize = OFF_PAYLOAD + PAYLOAD_CAP;

const _: () = assert!(core::mem::size_of::<RawEvent>() == RAW_EVENT_SIZE);
const _: () = assert!(RAW_EVENT_SIZE == 392);
const _: () = assert!(PAYLOAD_CAP.is_power_of_two());
