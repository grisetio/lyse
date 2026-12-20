#![allow(dead_code)]

pub const LAYOUT_VERSION: u16 = 1;
pub const PAYLOAD_CAP: usize = 256;
pub const COMM_LEN: usize = 16;
pub const ARG_COUNT: usize = 6;

pub const KIND_SYSCALL_ENTER: u16 = 1;
pub const KIND_SYSCALL_EXIT: u16 = 2;
pub const KIND_UPROBE: u16 = 3;
pub const KIND_URETPROBE: u16 = 4;
pub const KIND_KPROBE: u16 = 5;
pub const KIND_KRETPROBE: u16 = 6;

pub const FLAG_PAYLOAD_TRUNCATED: u16 = 1 << 0;
pub const FLAG_COMM_VALID: u16 = 1 << 1;
pub const FLAG_PAYLOAD_READ_FAILED: u16 = 1 << 2;
pub const KNOWN_FLAGS: u16 = FLAG_PAYLOAD_TRUNCATED | FLAG_COMM_VALID | FLAG_PAYLOAD_READ_FAILED;

pub const CONFIG_TARGET_TGID: u32 = 0;
pub const CONFIG_SLOTS: u32 = 4;

pub const CAPTURE_NONE: u8 = 0;
pub const CAPTURE_USER_BYTES: u8 = 1;
pub const CAPTURE_USER_CSTR: u8 = 2;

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

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawEvent {
    pub version: u16,
    pub kind: u16,
    pub flags: u16,
    pub _reserved: u16,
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
    pub payload_len: u32,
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
