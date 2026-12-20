use crate::profile::{Profile, Violation};
use std::ffi::OsString;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub mem_mb: Option<u64>,
    pub cpu_s: Option<u64>,
    pub nofile: Option<u64>,
    pub fsize_mb: Option<u64>,
}

impl Limits {
    pub const DEFAULT_FSIZE_MB: u64 = 1024;

    pub fn for_profile(profile: Profile) -> Self {
        Limits {
            mem_mb: Some(profile.default_mem_mb()),
            cpu_s: None,
            nofile: Some(profile.default_nofile()),
            fsize_mb: Some(Self::DEFAULT_FSIZE_MB),
        }
    }

    pub fn none() -> Self {
        Limits {
            mem_mb: None,
            cpu_s: None,
            nofile: None,
            fsize_mb: None,
        }
    }

    pub fn plan(&self) -> Vec<(RlimitKind, u64, u64)> {
        let mib = |v: u64| v.saturating_mul(1024 * 1024);
        let mut v = vec![(RlimitKind::Core, 0, 0)];
        if let Some(m) = self.mem_mb {
            v.push((RlimitKind::As, mib(m), mib(m)));
        }
        if let Some(c) = self.cpu_s {
            v.push((RlimitKind::Cpu, c, c.saturating_add(1)));
        }
        if let Some(n) = self.nofile {
            v.push((RlimitKind::Nofile, n, n));
        }
        if let Some(f) = self.fsize_mb {
            v.push((RlimitKind::Fsize, mib(f), mib(f)));
        }
        v
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RlimitKind {
    As,
    Cpu,
    Nofile,
    Fsize,
    Core,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum LandlockMode {
    #[default]
    BestEffort,
    Required,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct FsRules {
    pub ro: Vec<PathBuf>,
    pub rw: Vec<PathBuf>,
    pub exec: Vec<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunConfig {
    pub profile: Profile,
    pub namespaces: bool,
    pub fs: FsRules,
    pub limits: Limits,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub violation: Violation,
    pub landlock: LandlockMode,
    pub verbose: bool,
    pub program: OsString,
    pub args: Vec<OsString>,
}
