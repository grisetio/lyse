//! Kernel-side programs for the lyse Zone 3 trace collector.
//!
//! Every program writes one fixed-size [`RawEvent`] (layout shared with user
//! space through `../../src/layout.rs`) into the `EVENTS` ring buffer. The
//! programs only copy bytes; all redaction happens in user space, which turns
//! payloads and task names into hashes and handles.
//!
//! Maps:
//! - `CONFIG` (`Array<u64>`): slot 0 is the target TGID (0 = any).
//! - `PROBES` (`HashMap<u32, u64>`): capture rule per probe id, packed by
//!   `layout::pack_capture`.
//! - `EVENTS` (`RingBuf`): records for user space.
//!
//! Program names are part of the contract with `src/probe.rs`:
//! `lyse_uprobe`, `lyse_uretprobe`, `lyse_kp_<n>`, `lyse_krp_<n>`,
//! `lyse_sys_enter`, `lyse_sys_exit`.

#![no_std]
#![no_main]

use aya_ebpf::EbpfContext;
use aya_ebpf::helpers::generated::{bpf_get_attach_cookie, bpf_ktime_get_ns};
use aya_ebpf::helpers::{
    bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_probe_read_user_buf,
    bpf_probe_read_user_str_bytes,
};
use aya_ebpf::macros::{kprobe, kretprobe, map, tracepoint, uprobe, uretprobe};
use aya_ebpf::maps::{Array, HashMap, RingBuf};
use aya_ebpf::programs::{ProbeContext, RetProbeContext, TracePointContext};

#[path = "../../src/layout.rs"]
mod layout;

use layout::*;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1 << 22, 0);

#[map]
static CONFIG: Array<u64> = Array::with_max_entries(CONFIG_SLOTS, 0);

#[map]
static PROBES: HashMap<u32, u64> = HashMap::with_max_entries(64, 0);

/// Kernel probe ids, mirrored from `KernelProbe::probe_id` in `src/probe.rs`.
const KPROBE_ID_BASE: u32 = 0x1_0000;

#[inline(always)]
fn target_tgid() -> u32 {
    CONFIG.get(CONFIG_TARGET_TGID).copied().unwrap_or(0) as u32
}

#[inline(always)]
fn rule(probe_id: u32) -> u64 {
    // SAFETY: plain `u64` read; user space writes the map before attaching.
    unsafe { PROBES.get(&probe_id) }.copied().unwrap_or(0)
}

/// Instruction pointer of the probed context.
#[inline(always)]
fn ip_of<C: EbpfContext>(ctx: &C) -> u64 {
    let regs = ctx.as_ptr() as *const aya_ebpf::bindings::pt_regs;
    // SAFETY: probe contexts point at a `pt_regs`; read through the kernel.
    #[cfg(bpf_target_arch = "x86_64")]
    let ip = unsafe { aya_ebpf::helpers::bpf_probe_read(&raw const (*regs).rip) };
    #[cfg(bpf_target_arch = "aarch64")]
    let ip = unsafe { aya_ebpf::helpers::bpf_probe_read(&raw const (*regs).pc) };
    #[cfg(not(any(bpf_target_arch = "x86_64", bpf_target_arch = "aarch64")))]
    let ip: Result<u64, i32> = {
        let _ = regs;
        Ok(0)
    };
    ip.unwrap_or(0)
}

#[inline(always)]
fn args_of(ctx: &ProbeContext) -> [u64; ARG_COUNT] {
    let mut a = [0u64; ARG_COUNT];
    let mut i = 0;
    while i < ARG_COUNT {
        a[i] = ctx.arg::<u64>(i).unwrap_or(0);
        i += 1;
    }
    a
}

struct Record {
    kind: u16,
    probe_id: u32,
    nr: u32,
    ip: u64,
    args: [u64; ARG_COUNT],
    ret: u64,
    /// `(user pointer, packed capture rule)`.
    capture: Option<(u64, u64)>,
}

#[inline(always)]
fn emit(r: Record) {
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let want = target_tgid();
    if want != 0 && tgid != want {
        return;
    }
    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        return;
    };
    let ev = entry.as_mut_ptr();
    // SAFETY: `ev` points at a reserved, exclusively owned ring-buffer slot of
    // `size_of::<RawEvent>()` bytes. Every field is written before submit.
    unsafe {
        let mut flags = 0u16;
        (*ev).version = LAYOUT_VERSION;
        (*ev).kind = r.kind;
        (*ev)._reserved = 0;
        (*ev).probe_id = r.probe_id;
        (*ev).nr = r.nr;
        // The BPF target has no 64-bit atomic add in `core`; user space
        // numbers records in ring order instead.
        (*ev).seq = 0;
        (*ev).ts_ns = bpf_ktime_get_ns();
        (*ev).pid = tgid;
        (*ev).tid = pid_tgid as u32;
        (*ev).ip = r.ip;
        (*ev).args = r.args;
        (*ev).ret = r.ret;
        (*ev).payload_ptr = 0;
        (*ev).payload_len = 0;
        (*ev).payload_req = 0;
        match bpf_get_current_comm() {
            Ok(c) => {
                (*ev).comm = c;
                flags |= FLAG_COMM_VALID;
            }
            Err(_) => (*ev).comm = [0; COMM_LEN],
        }
        if let Some((ptr, rule)) = r.capture {
            let want = capture_len(rule) as usize;
            let n = if want > PAYLOAD_CAP {
                PAYLOAD_CAP
            } else {
                want
            };
            (*ev).payload_ptr = ptr;
            let buf = &mut (*ev).payload;
            match capture_mode(rule) {
                CAPTURE_USER_BYTES if n > 0 && ptr != 0 => {
                    (*ev).payload_req = want as u32;
                    if bpf_probe_read_user_buf(ptr as *const u8, &mut buf[..n]).is_ok() {
                        (*ev).payload_len = n as u32;
                    } else {
                        flags |= FLAG_PAYLOAD_READ_FAILED;
                    }
                }
                CAPTURE_USER_CSTR if n > 0 && ptr != 0 => {
                    match bpf_probe_read_user_str_bytes(ptr as *const u8, &mut buf[..n]) {
                        Ok(s) => {
                            let got = s.len();
                            (*ev).payload_len = got as u32;
                            (*ev).payload_req = got as u32;
                            if got >= n {
                                flags |= FLAG_PAYLOAD_TRUNCATED;
                            }
                        }
                        Err(_) => flags |= FLAG_PAYLOAD_READ_FAILED,
                    }
                }
                _ => {}
            }
        }
        (*ev).flags = flags;
    }
    entry.submit(0);
}

#[inline(always)]
fn capture_for(probe_id: u32, args: &[u64; ARG_COUNT]) -> Option<(u64, u64)> {
    let rule = rule(probe_id);
    if capture_mode(rule) == CAPTURE_NONE {
        return None;
    }
    let idx = capture_arg(rule) as usize;
    if idx >= ARG_COUNT {
        return None;
    }
    Some((args[idx], rule))
}

#[uprobe]
pub fn lyse_uprobe(ctx: ProbeContext) -> u32 {
    // SAFETY: the context pointer comes from the kernel.
    let id = unsafe { bpf_get_attach_cookie(ctx.as_ptr()) } as u32;
    let args = args_of(&ctx);
    emit(Record {
        kind: KIND_UPROBE,
        probe_id: id,
        nr: 0,
        ip: ip_of(&ctx),
        args,
        ret: 0,
        capture: capture_for(id, &args),
    });
    0
}

#[uretprobe]
pub fn lyse_uretprobe(ctx: RetProbeContext) -> u32 {
    // SAFETY: the context pointer comes from the kernel.
    let id = unsafe { bpf_get_attach_cookie(ctx.as_ptr()) } as u32;
    emit(Record {
        kind: KIND_URETPROBE,
        probe_id: id,
        nr: 0,
        ip: ip_of(&ctx),
        args: [0; ARG_COUNT],
        ret: ctx.ret::<u64>(),
        capture: None,
    });
    0
}

macro_rules! kernel_probe {
    ($entry:ident, $ret:ident, $n:expr) => {
        #[kprobe]
        pub fn $entry(ctx: ProbeContext) -> u32 {
            let id = KPROBE_ID_BASE + $n;
            let args = args_of(&ctx);
            emit(Record {
                kind: KIND_KPROBE,
                probe_id: id,
                nr: 0,
                ip: ip_of(&ctx),
                args,
                ret: 0,
                capture: capture_for(id, &args),
            });
            0
        }

        #[kretprobe]
        pub fn $ret(ctx: RetProbeContext) -> u32 {
            emit(Record {
                kind: KIND_KRETPROBE,
                probe_id: KPROBE_ID_BASE + $n,
                nr: 0,
                ip: ip_of(&ctx),
                args: [0; ARG_COUNT],
                ret: ctx.ret::<u64>(),
                capture: None,
            });
            0
        }
    };
}

kernel_probe!(lyse_kp_1, lyse_krp_1, 1);
kernel_probe!(lyse_kp_2, lyse_krp_2, 2);
kernel_probe!(lyse_kp_3, lyse_krp_3, 3);
kernel_probe!(lyse_kp_4, lyse_krp_4, 4);
kernel_probe!(lyse_kp_5, lyse_krp_5, 5);
kernel_probe!(lyse_kp_6, lyse_krp_6, 6);
kernel_probe!(lyse_kp_7, lyse_krp_7, 7);
kernel_probe!(lyse_kp_8, lyse_krp_8, 8);
kernel_probe!(lyse_kp_9, lyse_krp_9, 9);

/// `raw_syscalls:sys_enter`: `long id` at offset 8, `unsigned long args[6]`
/// at offset 16.
#[tracepoint]
pub fn lyse_sys_enter(ctx: TracePointContext) -> u32 {
    // SAFETY: offsets follow the tracepoint's format file.
    let nr = unsafe { ctx.read_at::<i64>(8) }.unwrap_or(-1);
    if nr < 0 {
        return 0;
    }
    let mut args = [0u64; ARG_COUNT];
    let mut i = 0;
    while i < ARG_COUNT {
        args[i] = unsafe { ctx.read_at::<u64>(16 + 8 * i) }.unwrap_or(0);
        i += 1;
    }
    emit(Record {
        kind: KIND_SYSCALL_ENTER,
        probe_id: 0,
        nr: nr as u32,
        ip: 0,
        args,
        ret: 0,
        capture: None,
    });
    0
}

/// `raw_syscalls:sys_exit`: `long id` at offset 8, `long ret` at offset 16.
#[tracepoint]
pub fn lyse_sys_exit(ctx: TracePointContext) -> u32 {
    // SAFETY: offsets follow the tracepoint's format file.
    let nr = unsafe { ctx.read_at::<i64>(8) }.unwrap_or(-1);
    if nr < 0 {
        return 0;
    }
    let ret = unsafe { ctx.read_at::<i64>(16) }.unwrap_or(0);
    emit(Record {
        kind: KIND_SYSCALL_EXIT,
        probe_id: 0,
        nr: nr as u32,
        ip: 0,
        args: [0; ARG_COUNT],
        ret: ret as u64,
        capture: None,
    });
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
pub static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
