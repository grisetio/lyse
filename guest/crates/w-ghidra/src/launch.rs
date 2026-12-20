use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use lyse_proto::hash::{hex_encode, sha256};

use crate::rpc::ChildSpec;

pub const PRE_SCRIPT: &str = "LysePreAnalysis.java";
pub const POST_SCRIPT: &str = "LyseDecompileRpc.java";
pub const PROJECT_NAME: &str = "lyse";

pub const FORBIDDEN_FLAGS: &[&str] = &["-connect", "-p", "-keystore", "-commit", "-okToDelete"];

#[derive(Debug, Clone)]
pub struct JailConfig {
    pub program: PathBuf,
    pub extra_args: Vec<OsString>,
}

#[derive(Debug, Clone)]
pub struct LaunchConfig {
    pub sample: PathBuf,
    pub headless: PathBuf,
    pub headless_prefix: Vec<OsString>,
    pub ghidra_home: Option<PathBuf>,
    pub script_dir: PathBuf,
    pub scratch_root: PathBuf,
    pub java_home: Option<PathBuf>,
    pub max_cpu: Option<u32>,
    pub analysis_timeout_s: Option<u32>,
    pub jail: Option<JailConfig>,
    pub path_env: Option<OsString>,
}

#[derive(Debug)]
pub struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    pub fn create(root: &Path, nonce: &str) -> io::Result<Self> {
        let path = root.join(format!("w-ghidra-{}", &nonce[..nonce.len().min(16)]));
        fs::create_dir_all(&path)?;
        let dir = Self { path };
        for sub in ["project", "home", "tmp", "config", "cache", "log"] {
            fs::create_dir_all(dir.path.join(sub))?;
        }
        Ok(dir)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn new_nonce() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut seed = Vec::with_capacity(64);
    let mut rnd = [0u8; 32];
    if fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut rnd))
        .is_ok()
    {
        seed.extend_from_slice(&rnd);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    seed.extend_from_slice(&now.to_le_bytes());
    seed.extend_from_slice(&std::process::id().to_le_bytes());
    seed.extend_from_slice(&COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    hex_encode(&sha256(&seed)[..16])
}

pub const STAGED_SAMPLE_DIR: &str = "input";

pub fn stage_sample(sample: &Path, scratch: &Path) -> io::Result<Option<PathBuf>> {
    if fs::metadata(sample)?.is_file() {
        return Ok(None);
    }
    let dir = scratch.join(STAGED_SAMPLE_DIR);
    fs::create_dir_all(&dir)?;
    let dest = dir.join(sample.file_name().unwrap_or_else(|| "sample".as_ref()));
    let mut src = fs::File::open(sample)?;
    let mut dst = fs::File::create(&dest)?;
    io::copy(&mut src, &mut dst)?;
    dst.sync_all()?;
    Ok(Some(dest))
}

pub fn headless_args(cfg: &LaunchConfig, scratch: &Path, nonce: &str) -> Vec<OsString> {
    let mut a: Vec<OsString> = vec![
        scratch.join("project").into(),
        PROJECT_NAME.into(),
        "-import".into(),
        cfg.sample.clone().into(),
        "-scriptPath".into(),
        cfg.script_dir.clone().into(),
        "-preScript".into(),
        PRE_SCRIPT.into(),
        "-postScript".into(),
        POST_SCRIPT.into(),
        nonce.into(),
        "-readOnly".into(),
        "-deleteProject".into(),
        "-log".into(),
        scratch.join("log").join("application.log").into(),
        "-scriptlog".into(),
        scratch.join("log").join("script.log").into(),
    ];
    if let Some(n) = cfg.max_cpu {
        a.push("-max-cpu".into());
        a.push(n.to_string().into());
    }
    if let Some(s) = cfg.analysis_timeout_s {
        a.push("-analysisTimeoutPerFile".into());
        a.push(s.to_string().into());
    }
    a
}

pub fn child_spec(cfg: &LaunchConfig, scratch: &Path, nonce: &str) -> ChildSpec {
    let mut headless = cfg.headless_prefix.clone();
    headless.extend(headless_args(cfg, scratch, nonce));
    let (program, args) = match &cfg.jail {
        None => (cfg.headless.clone(), headless),
        Some(jail) => {
            let mut a: Vec<OsString> = vec!["--profile".into(), "jvm-decompiler".into()];
            let mut ro = |p: &Path| {
                a.push("--ro".into());
                a.push(p.into());
            };
            ro(&cfg.sample);
            ro(&cfg.script_dir);
            if let Some(h) = &cfg.ghidra_home {
                ro(h);
            }
            if let Some(j) = &cfg.java_home {
                ro(j);
            }
            a.push("--rw".into());
            a.push(scratch.into());
            for p in [&cfg.ghidra_home, &cfg.java_home].into_iter().flatten() {
                a.push("--exec".into());
                a.push(p.into());
            }
            a.extend(jail.extra_args.iter().cloned());
            a.push("--".into());
            a.push(cfg.headless.clone().into());
            a.extend(headless);
            (jail.program.clone(), a)
        }
    };
    ChildSpec {
        program,
        args,
        env: child_env(cfg, scratch),
        cwd: Some(scratch.to_path_buf()),
        own_group: cfg.headless_prefix.is_empty(),
    }
}

fn child_env(cfg: &LaunchConfig, scratch: &Path) -> Vec<(OsString, OsString)> {
    let mut env: Vec<(OsString, OsString)> = vec![
        ("HOME".into(), scratch.join("home").into()),
        ("TMPDIR".into(), scratch.join("tmp").into()),
        ("XDG_CONFIG_HOME".into(), scratch.join("config").into()),
        ("XDG_CACHE_HOME".into(), scratch.join("cache").into()),
        ("LANG".into(), "C.UTF-8".into()),
        ("LC_ALL".into(), "C.UTF-8".into()),
    ];
    env.push((
        "PATH".into(),
        cfg.path_env
            .clone()
            .unwrap_or_else(|| "/usr/bin:/bin".into()),
    ));
    if let Some(j) = &cfg.java_home {
        env.push(("JAVA_HOME".into(), j.into()));
    }
    let home = scratch.join("home");
    let tmp = scratch.join("tmp");
    if let (Some(h), Some(t)) = (home.to_str(), tmp.to_str())
        && !h.contains(char::is_whitespace)
        && !t.contains(char::is_whitespace)
    {
        env.push((
            "JAVA_TOOL_OPTIONS".into(),
            format!("-Djava.awt.headless=true -Duser.home={h} -Djava.io.tmpdir={t}").into(),
        ));
    }
    env
}
