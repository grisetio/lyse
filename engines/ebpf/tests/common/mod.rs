//! Shared fixtures: a scripted ring-buffer backend that replays hostile
//! records, and leak scanning helpers (INV-RED-7).

#![allow(dead_code)]

use std::io::Cursor;

use lyse_engine_ebpf::events::RawRecord;
use lyse_engine_ebpf::layout::{
    FLAG_COMM_VALID, FLAG_PAYLOAD_TRUNCATED, KIND_KPROBE, KIND_SYSCALL_ENTER, KIND_SYSCALL_EXIT,
    KIND_UPROBE, KIND_URETPROBE, OFF_KIND, OFF_PAYLOAD_LEN, OFF_RESERVED,
};
use lyse_engine_ebpf::probe::{Capture, KernelProbe, KprobeSpec, TracePlan, UprobeSpec};
use lyse_engine_ebpf::wire::{Inbound, TraceResponse, read_inbound};
use lyse_engine_ebpf::{BackendError, PollStatus, TraceBackend};
use lyse_proto::id::SliceSha256;

/// A unique marker planted in every target-controlled channel.
pub const CANARY: &str = "LYSECANARY7f3a9c";

pub fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Panics if the canary appears in `bytes` as UTF-8 or UTF-16LE.
pub fn assert_no_canary(channel: &str, bytes: &[u8]) {
    for n in [CANARY.as_bytes().to_vec(), utf16le(CANARY)] {
        assert!(
            !bytes.windows(n.len()).any(|w| w == n.as_slice()),
            "canary leaked into {channel}"
        );
    }
    assert!(
        !bytes.windows(10).any(|w| w == b"LYSECANARY"),
        "canary fragment leaked into {channel}"
    );
}

pub const TGID: u32 = 4242;
pub const ENTRY_VA: u64 = 0x401000;

pub fn slice() -> SliceSha256 {
    SliceSha256::digest(b"sample")
}

pub fn plan() -> TracePlan {
    TracePlan {
        target_tgid: TGID,
        uprobes: vec![UprobeSpec {
            id: 1,
            entry_va: ENTRY_VA,
            file_offset: 0x1000,
            on_return: true,
            capture: Capture::UserCStr {
                arg: 0,
                max_len: 128,
            },
        }],
        kprobes: vec![KprobeSpec {
            probe: KernelProbe::OpenAt,
            on_return: false,
        }],
        syscalls: true,
        max_events: 100,
        max_secs: 5,
    }
}

/// Records whose every target-controlled byte carries the canary.
pub fn hostile_records() -> Vec<Vec<u8>> {
    let c = CANARY;
    let mut out = Vec::new();

    let mut r = RawRecord::new(KIND_UPROBE);
    r.probe_id = 1;
    r.seq = 1;
    r.pid = TGID;
    r.tid = TGID;
    r.flags = FLAG_COMM_VALID;
    r.comm = c.as_bytes()[..15].to_vec();
    r.payload = format!("/etc/{c}/secret").into_bytes();
    r.payload_ptr = 0x7ffd_1000;
    r.payload_req = 128;
    out.push(r.to_bytes());

    let mut r = RawRecord::new(KIND_URETPROBE);
    r.probe_id = 1;
    r.seq = 2;
    r.ret = 0;
    r.flags = FLAG_COMM_VALID | FLAG_PAYLOAD_TRUNCATED;
    r.comm = c.as_bytes().to_vec();
    r.payload = utf16le(&format!("wide {c}"));
    r.payload_ptr = 0x7ffd_2000;
    out.push(r.to_bytes());

    let mut r = RawRecord::new(KIND_KPROBE);
    r.probe_id = KernelProbe::OpenAt.probe_id();
    r.seq = 3;
    r.payload = format!("{c}.conf\0").repeat(32).into_bytes();
    r.payload_ptr = 0x7ffd_3000;
    r.payload_req = 256;
    out.push(r.to_bytes());

    let mut r = RawRecord::new(KIND_SYSCALL_ENTER);
    r.nr = 1;
    r.seq = 4;
    r.payload = c.as_bytes().to_vec();
    out.push(r.to_bytes());

    let mut r = RawRecord::new(KIND_SYSCALL_EXIT);
    r.nr = 1;
    r.seq = 5;
    r.ret = 16;
    out.push(r.to_bytes());

    // Malformed records that still embed the canary.
    let mut bad = RawRecord::new(KIND_UPROBE);
    bad.probe_id = 1;
    bad.payload = c.as_bytes().to_vec();
    let mut b = bad.to_bytes();
    b[OFF_KIND] = 0x7f;
    out.push(b);
    let mut b = bad.to_bytes();
    b[OFF_RESERVED] = 1;
    out.push(b);
    let mut b = bad.to_bytes();
    b[OFF_PAYLOAD_LEN..OFF_PAYLOAD_LEN + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    out.push(b);
    out.push(c.as_bytes().to_vec());
    let mut unknown = RawRecord::new(KIND_UPROBE);
    unknown.probe_id = 99;
    unknown.payload = c.as_bytes().to_vec();
    out.push(unknown.to_bytes());
    out
}

/// Replays `records`, then reports the target as exited.
pub struct ScriptedBackend {
    pub records: Vec<Vec<u8>>,
    pub start_error: Option<BackendError>,
    pub poll_error: Option<BackendError>,
    pub exit: bool,
    pub stopped: std::rc::Rc<std::cell::Cell<u32>>,
}

impl ScriptedBackend {
    pub fn new(records: Vec<Vec<u8>>) -> Self {
        Self {
            records,
            start_error: None,
            poll_error: None,
            exit: true,
            stopped: Default::default(),
        }
    }
}

impl TraceBackend for ScriptedBackend {
    fn start(&mut self, plan: &TracePlan) -> Result<u16, BackendError> {
        if let Some(e) = self.start_error {
            return Err(e);
        }
        Ok((plan.uprobes.len() * 2 + plan.kprobes.len() + 2) as u16)
    }

    fn poll(&mut self, out: &mut Vec<Vec<u8>>, max: usize) -> Result<PollStatus, BackendError> {
        if let Some(e) = self.poll_error {
            return Err(e);
        }
        let n = max.min(self.records.len());
        out.extend(self.records.drain(..n));
        Ok(if self.exit && self.records.is_empty() {
            PollStatus::TargetExited
        } else {
            PollStatus::Active
        })
    }

    fn stop(&mut self) {
        self.stopped.set(self.stopped.get() + 1);
    }
}

pub fn responses(bytes: &[u8]) -> Vec<TraceResponse> {
    let mut cur = Cursor::new(bytes);
    let mut out = Vec::new();
    loop {
        match read_inbound(&mut cur, TraceResponse::decode_payload).unwrap() {
            Inbound::Msg(m) => out.push(m),
            Inbound::Eof => return out,
            Inbound::Malformed | Inbound::Oversized => panic!("bad response frame"),
        }
    }
}
