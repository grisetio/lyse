use crate::layout::{
    CAPTURE_NONE, CAPTURE_USER_BYTES, CAPTURE_USER_CSTR, PAYLOAD_CAP, pack_capture,
};

pub const MAX_PROBES: usize = 64;
pub const MAX_EVENTS_CAP: u32 = 1_000_000;
pub const MAX_SECS_CAP: u32 = 600;
pub const UPROBE_ID_LIMIT: u32 = 0x1_0000;
pub const KPROBE_ID_BASE: u32 = 0x1_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelArch {
    X86_64,
    Aarch64,
}

impl KernelArch {
    pub const fn host() -> Option<Self> {
        if cfg!(target_arch = "x86_64") {
            Some(Self::X86_64)
        } else if cfg!(target_arch = "aarch64") {
            Some(Self::Aarch64)
        } else {
            None
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KernelProbe {
    OpenAt = 1,
    VfsRead = 2,
    VfsWrite = 3,
    Execve = 4,
    Clone = 5,
    Exit = 6,
    Mmap = 7,
    Mprotect = 8,
    Ptrace = 9,
}

impl KernelProbe {
    pub const ALL: [Self; 9] = [
        Self::OpenAt,
        Self::VfsRead,
        Self::VfsWrite,
        Self::Execve,
        Self::Clone,
        Self::Exit,
        Self::Mmap,
        Self::Mprotect,
        Self::Ptrace,
    ];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::OpenAt,
            2 => Self::VfsRead,
            3 => Self::VfsWrite,
            4 => Self::Execve,
            5 => Self::Clone,
            6 => Self::Exit,
            7 => Self::Mmap,
            8 => Self::Mprotect,
            9 => Self::Ptrace,
            _ => return None,
        })
    }

    pub const fn probe_id(self) -> u32 {
        KPROBE_ID_BASE + self as u32
    }

    pub const fn from_probe_id(id: u32) -> Option<Self> {
        if id <= KPROBE_ID_BASE || id > KPROBE_ID_BASE + 0xff {
            return None;
        }
        Self::from_u8((id - KPROBE_ID_BASE) as u8)
    }

    pub const fn symbol(self, arch: KernelArch) -> &'static str {
        match (self, arch) {
            (Self::OpenAt, _) => "do_sys_openat2",
            (Self::VfsRead, _) => "vfs_read",
            (Self::VfsWrite, _) => "vfs_write",
            (Self::Execve, KernelArch::X86_64) => "__x64_sys_execve",
            (Self::Execve, KernelArch::Aarch64) => "__arm64_sys_execve",
            (Self::Clone, _) => "kernel_clone",
            (Self::Exit, _) => "do_exit",
            (Self::Mmap, _) => "do_mmap",
            (Self::Mprotect, _) => "do_mprotect_pkey",
            (Self::Ptrace, KernelArch::X86_64) => "__x64_sys_ptrace",
            (Self::Ptrace, KernelArch::Aarch64) => "__arm64_sys_ptrace",
        }
    }

    pub const fn entry_program(self) -> &'static str {
        match self {
            Self::OpenAt => "lyse_kp_1",
            Self::VfsRead => "lyse_kp_2",
            Self::VfsWrite => "lyse_kp_3",
            Self::Execve => "lyse_kp_4",
            Self::Clone => "lyse_kp_5",
            Self::Exit => "lyse_kp_6",
            Self::Mmap => "lyse_kp_7",
            Self::Mprotect => "lyse_kp_8",
            Self::Ptrace => "lyse_kp_9",
        }
    }

    pub const fn return_program(self) -> &'static str {
        match self {
            Self::OpenAt => "lyse_krp_1",
            Self::VfsRead => "lyse_krp_2",
            Self::VfsWrite => "lyse_krp_3",
            Self::Execve => "lyse_krp_4",
            Self::Clone => "lyse_krp_5",
            Self::Exit => "lyse_krp_6",
            Self::Mmap => "lyse_krp_7",
            Self::Mprotect => "lyse_krp_8",
            Self::Ptrace => "lyse_krp_9",
        }
    }

    pub const fn capture(self) -> Capture {
        match self {
            Self::OpenAt => Capture::UserCStr {
                arg: 1,
                max_len: PAYLOAD_CAP as u16,
            },
            Self::VfsWrite => Capture::UserBytes {
                arg: 1,
                len: PAYLOAD_CAP as u16,
            },
            _ => Capture::None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capture {
    None,
    UserBytes { arg: u8, len: u16 },
    UserCStr { arg: u8, max_len: u16 },
}

impl Capture {
    pub const fn packed(self) -> u64 {
        match self {
            Self::None => pack_capture(CAPTURE_NONE, 0, 0),
            Self::UserBytes { arg, len } => pack_capture(CAPTURE_USER_BYTES, arg, len),
            Self::UserCStr { arg, max_len } => pack_capture(CAPTURE_USER_CSTR, arg, max_len),
        }
    }

    fn validate(self) -> Result<(), PlanError> {
        let (arg, len) = match self {
            Self::None => return Ok(()),
            Self::UserBytes { arg, len } => (arg, len),
            Self::UserCStr { arg, max_len } => (arg, max_len),
        };
        if usize::from(arg) >= crate::layout::ARG_COUNT {
            return Err(PlanError::BadCaptureArg);
        }
        if len == 0 || usize::from(len) > PAYLOAD_CAP {
            return Err(PlanError::BadCaptureLen);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UprobeSpec {
    pub id: u32,
    pub entry_va: u64,
    pub file_offset: u64,
    pub on_return: bool,
    pub capture: Capture,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KprobeSpec {
    pub probe: KernelProbe,
    pub on_return: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracePlan {
    pub target_tgid: u32,
    pub uprobes: Vec<UprobeSpec>,
    pub kprobes: Vec<KprobeSpec>,
    pub syscalls: bool,
    pub max_events: u32,
    pub max_secs: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    Empty,
    TooManyProbes,
    BadUprobeId,
    DuplicateUprobeId,
    DuplicateKprobe,
    BadCaptureArg,
    BadCaptureLen,
    NeedsTargetPid,
    BadLimits,
}

impl PlanError {
    pub const fn detail(self) -> u64 {
        self as u64 + 1
    }
}

impl TracePlan {
    pub fn validate(&self) -> Result<(), PlanError> {
        if self.uprobes.is_empty() && self.kprobes.is_empty() && !self.syscalls {
            return Err(PlanError::Empty);
        }
        if self.uprobes.len() + self.kprobes.len() > MAX_PROBES {
            return Err(PlanError::TooManyProbes);
        }
        if self.max_events == 0
            || self.max_events > MAX_EVENTS_CAP
            || self.max_secs == 0
            || self.max_secs > MAX_SECS_CAP
        {
            return Err(PlanError::BadLimits);
        }
        if self.target_tgid == 0 && (self.syscalls || !self.kprobes.is_empty()) {
            return Err(PlanError::NeedsTargetPid);
        }
        let mut ids = std::collections::HashSet::new();
        for u in &self.uprobes {
            if u.id == 0 || u.id >= UPROBE_ID_LIMIT {
                return Err(PlanError::BadUprobeId);
            }
            if !ids.insert(u.id) {
                return Err(PlanError::DuplicateUprobeId);
            }
            u.capture.validate()?;
        }
        let mut seen = std::collections::HashSet::new();
        for k in &self.kprobes {
            if !seen.insert(k.probe) {
                return Err(PlanError::DuplicateKprobe);
            }
        }
        Ok(())
    }

    pub fn uprobe(&self, id: u32) -> Option<&UprobeSpec> {
        self.uprobes.iter().find(|u| u.id == id)
    }

    pub fn has_kprobe(&self, p: KernelProbe) -> Option<&KprobeSpec> {
        self.kprobes.iter().find(|k| k.probe == p)
    }
}

#[cfg(all(feature = "aya-ebpf", target_os = "linux"))]
pub mod live {

    use std::num::NonZeroU32;
    use std::path::PathBuf;

    use aya::Ebpf;
    use aya::maps::{Array, HashMap, MapData, RingBuf};
    use aya::programs::uprobe::{UProbeAttachLocation, UProbeAttachPoint, UProbeScope};
    use aya::programs::{KProbe, TracePoint, UProbe};

    use super::{KernelArch, TracePlan, UprobeSpec};
    use crate::layout::CONFIG_TARGET_TGID;
    use crate::{BackendError, PollStatus, TraceBackend};

    #[derive(Debug, Clone)]
    pub struct AyaConfig {
        pub object: PathBuf,
        pub sample: PathBuf,
    }

    pub struct AyaBackend {
        cfg: AyaConfig,
        arch: KernelArch,
        ebpf: Option<Ebpf>,
        ring: Option<RingBuf<MapData>>,
        tgid: u32,
    }

    impl AyaBackend {
        pub fn new(cfg: AyaConfig) -> Result<Self, BackendError> {
            let arch = KernelArch::host().ok_or(BackendError::UnsupportedArch)?;
            Ok(Self {
                cfg,
                arch,
                ebpf: None,
                ring: None,
                tgid: 0,
            })
        }

        fn attach_uprobes(
            ebpf: &mut Ebpf,
            program: &str,
            specs: &[&UprobeSpec],
            sample: &PathBuf,
            scope: UProbeScope,
        ) -> Result<u16, BackendError> {
            if specs.is_empty() {
                return Ok(0);
            }
            let prog: &mut UProbe = ebpf
                .program_mut(program)
                .ok_or(BackendError::LoadFailed)?
                .try_into()
                .map_err(|_| BackendError::LoadFailed)?;
            prog.load().map_err(|_| BackendError::LoadFailed)?;
            let points: Vec<UProbeAttachPoint<'static>> = specs
                .iter()
                .map(|u| UProbeAttachPoint {
                    location: UProbeAttachLocation::AbsoluteOffset(u.file_offset),
                    cookie: Some(u64::from(u.id)),
                })
                .collect();
            prog.attach(points, sample, scope)
                .map_err(|_| BackendError::AttachFailed)?;
            Ok(u16::try_from(specs.len()).unwrap_or(u16::MAX))
        }

        fn attach_kprobe(ebpf: &mut Ebpf, program: &str, symbol: &str) -> Result<(), BackendError> {
            let prog: &mut KProbe = ebpf
                .program_mut(program)
                .ok_or(BackendError::LoadFailed)?
                .try_into()
                .map_err(|_| BackendError::LoadFailed)?;
            prog.load().map_err(|_| BackendError::LoadFailed)?;
            prog.attach(symbol, 0)
                .map_err(|_| BackendError::AttachFailed)?;
            Ok(())
        }

        fn attach_tracepoint(
            ebpf: &mut Ebpf,
            program: &str,
            name: &str,
        ) -> Result<(), BackendError> {
            let prog: &mut TracePoint = ebpf
                .program_mut(program)
                .ok_or(BackendError::LoadFailed)?
                .try_into()
                .map_err(|_| BackendError::LoadFailed)?;
            prog.load().map_err(|_| BackendError::LoadFailed)?;
            prog.attach("raw_syscalls", name)
                .map_err(|_| BackendError::AttachFailed)?;
            Ok(())
        }
    }

    impl TraceBackend for AyaBackend {
        fn start(&mut self, plan: &TracePlan) -> Result<u16, BackendError> {
            self.stop();
            let mut ebpf =
                Ebpf::load_file(&self.cfg.object).map_err(|_| BackendError::LoadFailed)?;

            {
                let mut config: Array<_, u64> =
                    Array::try_from(ebpf.map_mut("CONFIG").ok_or(BackendError::MapFailed)?)
                        .map_err(|_| BackendError::MapFailed)?;
                config
                    .set(CONFIG_TARGET_TGID, &u64::from(plan.target_tgid), 0)
                    .map_err(|_| BackendError::MapFailed)?;
            }
            {
                let mut rules: HashMap<_, u32, u64> =
                    HashMap::try_from(ebpf.map_mut("PROBES").ok_or(BackendError::MapFailed)?)
                        .map_err(|_| BackendError::MapFailed)?;
                for u in &plan.uprobes {
                    rules
                        .insert(&u.id, &u.capture.packed(), 0)
                        .map_err(|_| BackendError::MapFailed)?;
                }
                for k in &plan.kprobes {
                    rules
                        .insert(&k.probe.probe_id(), &k.probe.capture().packed(), 0)
                        .map_err(|_| BackendError::MapFailed)?;
                }
            }

            let scope = NonZeroU32::new(plan.target_tgid)
                .map_or(UProbeScope::AllProcesses, UProbeScope::OneProcess);
            let entries: Vec<&UprobeSpec> = plan.uprobes.iter().collect();
            let returns: Vec<&UprobeSpec> = plan.uprobes.iter().filter(|u| u.on_return).collect();
            let mut attached = 0u16;
            attached = attached.saturating_add(Self::attach_uprobes(
                &mut ebpf,
                "lyse_uprobe",
                &entries,
                &self.cfg.sample,
                scope,
            )?);
            attached = attached.saturating_add(Self::attach_uprobes(
                &mut ebpf,
                "lyse_uretprobe",
                &returns,
                &self.cfg.sample,
                scope,
            )?);
            for k in &plan.kprobes {
                let sym = k.probe.symbol(self.arch);
                Self::attach_kprobe(&mut ebpf, k.probe.entry_program(), sym)?;
                attached = attached.saturating_add(1);
                if k.on_return {
                    Self::attach_kprobe(&mut ebpf, k.probe.return_program(), sym)?;
                    attached = attached.saturating_add(1);
                }
            }
            if plan.syscalls {
                Self::attach_tracepoint(&mut ebpf, "lyse_sys_enter", "sys_enter")?;
                Self::attach_tracepoint(&mut ebpf, "lyse_sys_exit", "sys_exit")?;
                attached = attached.saturating_add(2);
            }

            let ring = RingBuf::try_from(ebpf.take_map("EVENTS").ok_or(BackendError::RingFailed)?)
                .map_err(|_| BackendError::RingFailed)?;
            self.ring = Some(ring);
            self.ebpf = Some(ebpf);
            self.tgid = plan.target_tgid;
            Ok(attached)
        }

        fn poll(&mut self, out: &mut Vec<Vec<u8>>, max: usize) -> Result<PollStatus, BackendError> {
            let ring = self.ring.as_mut().ok_or(BackendError::RingFailed)?;
            while out.len() < max {
                let Some(item) = ring.next() else { break };
                out.push(item.to_vec());
            }
            if self.tgid != 0 && !std::path::Path::new(&format!("/proc/{}", self.tgid)).exists() {
                return Ok(PollStatus::TargetExited);
            }
            Ok(PollStatus::Active)
        }

        fn stop(&mut self) {
            self.ring = None;
            self.ebpf = None;
            self.tgid = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::{capture_arg, capture_len, capture_mode};

    fn plan() -> TracePlan {
        TracePlan {
            target_tgid: 42,
            uprobes: vec![UprobeSpec {
                id: 1,
                entry_va: 0x401000,
                file_offset: 0x1000,
                on_return: true,
                capture: Capture::UserCStr {
                    arg: 0,
                    max_len: 64,
                },
            }],
            kprobes: vec![KprobeSpec {
                probe: KernelProbe::OpenAt,
                on_return: false,
            }],
            syscalls: true,
            max_events: 1000,
            max_secs: 10,
        }
    }

    #[test]
    fn valid_plan_passes() {
        assert_eq!(plan().validate(), Ok(()));
    }

    #[test]
    fn invalid_plans_are_rejected() {
        let mut p = plan();
        p.target_tgid = 0;
        assert_eq!(p.validate(), Err(PlanError::NeedsTargetPid));

        let mut p = plan();
        p.uprobes[0].id = 0;
        assert_eq!(p.validate(), Err(PlanError::BadUprobeId));

        let mut p = plan();
        p.uprobes.push(p.uprobes[0]);
        assert_eq!(p.validate(), Err(PlanError::DuplicateUprobeId));

        let mut p = plan();
        p.kprobes.push(p.kprobes[0]);
        assert_eq!(p.validate(), Err(PlanError::DuplicateKprobe));

        let mut p = plan();
        p.uprobes[0].capture = Capture::UserBytes { arg: 6, len: 8 };
        assert_eq!(p.validate(), Err(PlanError::BadCaptureArg));

        let mut p = plan();
        p.uprobes[0].capture = Capture::UserBytes { arg: 0, len: 257 };
        assert_eq!(p.validate(), Err(PlanError::BadCaptureLen));

        let mut p = plan();
        p.max_secs = MAX_SECS_CAP + 1;
        assert_eq!(p.validate(), Err(PlanError::BadLimits));

        let p = TracePlan {
            target_tgid: 1,
            uprobes: vec![],
            kprobes: vec![],
            syscalls: false,
            max_events: 1,
            max_secs: 1,
        };
        assert_eq!(p.validate(), Err(PlanError::Empty));

        let mut p = plan();
        p.uprobes = (1..=MAX_PROBES as u32)
            .map(|id| UprobeSpec { id, ..p.uprobes[0] })
            .collect();
        assert_eq!(p.validate(), Err(PlanError::TooManyProbes));
    }

    #[test]
    fn kernel_probe_ids_round_trip() {
        for p in KernelProbe::ALL {
            assert_eq!(KernelProbe::from_u8(p.as_u8()), Some(p));
            assert_eq!(KernelProbe::from_probe_id(p.probe_id()), Some(p));
            assert!(p.entry_program().ends_with(&p.as_u8().to_string()));
            assert!(p.return_program().ends_with(&p.as_u8().to_string()));
            for arch in [KernelArch::X86_64, KernelArch::Aarch64] {
                assert!(!p.symbol(arch).is_empty());
            }
        }
        assert_eq!(KernelProbe::from_probe_id(7), None);
        assert_eq!(KernelProbe::from_probe_id(KPROBE_ID_BASE), None);
        assert_eq!(KernelProbe::from_probe_id(KPROBE_ID_BASE + 200), None);
    }

    #[test]
    fn capture_packing_round_trips() {
        let v = Capture::UserBytes { arg: 3, len: 200 }.packed();
        assert_eq!(capture_mode(v), CAPTURE_USER_BYTES);
        assert_eq!(capture_arg(v), 3);
        assert_eq!(capture_len(v), 200);
        assert_eq!(Capture::None.packed(), 0);
    }
}
