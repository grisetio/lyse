//! Hermetic live `lysed` + `lyse-trustd` + `w-verify` stack for `lyse` and
//! `lyse-shim` evaluation arms (zero `unsafe`).
//!
//! Matches Track 2A's exact `lyse-trustd` local-verify flags:
//! - `lyse-trust init --state <S> --trust-pub <S>/trust.pub`
//! - `lyse-trustd --state <S> --trust-pub <S>/trust.pub --trust-sock <S>/run/trust.sock
//!     --human-sock <S>/run/human.sock --publish-interval-ms 5 --zone2b local-process
//!     --w-verify <w-verify> --sleigh-dir <sleigh-dir> --allow-single-uid-for-test
//!     [--zone2b-jail <lyse-jail>]`
//! - `lysed --state <S> --sock <S>/run/lysed.sock --trust-sock <S>/run/trust.sock
//!     --backend local-guest --allow-local-guest-for-test --lyse-guest <lyse-guest>
//!     --w-native <w-native> [--w-kuna <w-kuna> --kuna-bin <kuna>]
//!     --workers 1 --max-live-vms 1 --disable-bg-t3`
//!
//! `lyse` always connects to `<LYSE_STATE>/run/lysed.sock`, so the sockets must
//! live under the state directory. In hermetic mode the state directory itself
//! is `/tmp/le-<8hex>`, which keeps `<S>/run/lysed.sock` at 31 bytes, far below
//! macOS's 104-byte `sun_path` limit. Every child runs in its own process group
//! (`CommandExt::process_group(0)`) killed safely via `/bin/kill -KILL -- -<pgid>`.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use super::rss::{apply_single_core_env, command_with_cpu_pin};
use crate::util::{
    Captured, Result, err, hex, is_executable, make_tree_writable, random_bytes, repo_root,
};

/// Stack deployment mode recorded in `receipt.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustMode {
    Hermetic,
    Provisioned,
}

impl TrustMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "hermetic" => Ok(Self::Hermetic),
            "provisioned" => Ok(Self::Provisioned),
            other => Err(err(format!(
                "unknown trust mode {other:?} (expected hermetic or provisioned)"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hermetic => "hermetic",
            Self::Provisioned => "provisioned",
        }
    }
}

/// Paths and options for launching a live [`LyseStack`].
#[derive(Debug, Clone)]
pub struct StackConfig {
    pub mode: TrustMode,
    pub state_dir: PathBuf,
    pub lyse_bin: PathBuf,
    pub lyse_shim_bin: Option<PathBuf>,
    pub lyse_trust_bin: PathBuf,
    pub lyse_trustd_bin: PathBuf,
    pub lysed_bin: PathBuf,
    pub lyse_guest_bin: PathBuf,
    pub w_native_bin: PathBuf,
    pub w_verify_bin: PathBuf,
    pub w_kuna_bin: Option<PathBuf>,
    pub kuna_bin: Option<PathBuf>,
    pub lyse_jail_bin: Option<PathBuf>,
    pub sleigh_dir: PathBuf,
    pub pinned_cpu: Option<u32>,
    pub keep_state: bool,
}

impl StackConfig {
    /// Discover binaries from explicit overrides, env vars, `target/eval/{release,debug}`,
    /// `target/{release,debug}`, `guest/target/{release,debug}`, and `PATH`.
    pub fn discover(
        state_dir: PathBuf,
        mode: TrustMode,
        w_native_override: Option<&Path>,
        w_verify_override: Option<&Path>,
        sleigh_override: Option<&Path>,
        pinned_cpu: Option<u32>,
        keep_state: bool,
    ) -> Result<Self> {
        let lyse_bin = discover_eval_bin(None, "LYSE_BIN", "lyse").ok_or_else(|| {
            err("lyse CLI binary not found (build target/eval/release/lyse or set LYSE_BIN)")
        })?;
        let lyse_shim_bin = discover_eval_bin(None, "LYSE_SHIM_BIN", "lyse-shim");
        let lyse_trust_bin =
            discover_eval_bin(None, "LYSE_TRUST_BIN", "lyse-trust").ok_or_else(|| {
                err("lyse-trust binary not found (set LYSE_TRUST_BIN or run eval-build)")
            })?;
        let lyse_trustd_bin = discover_eval_bin(None, "LYSE_TRUSTD_BIN", "lyse-trustd")
            .ok_or_else(|| {
                err("lyse-trustd binary not found (set LYSE_TRUSTD_BIN or run eval-build)")
            })?;
        let lysed_bin = discover_eval_bin(None, "LYSED_BIN", "lysed")
            .ok_or_else(|| err("lysed binary not found (set LYSED_BIN or run eval-build)"))?;
        let lyse_guest_bin =
            discover_eval_bin(None, "LYSE_GUEST_BIN", "lyse-guest").ok_or_else(|| {
                err("lyse-guest binary not found (set LYSE_GUEST_BIN or run eval-build)")
            })?;
        let w_native_bin = discover_eval_bin(w_native_override, "LYSE_W_NATIVE", "w-native")
            .ok_or_else(|| {
                err("w-native binary not found (pass --w-native or set LYSE_W_NATIVE)")
            })?;
        let w_verify_bin = discover_eval_bin(w_verify_override, "LYSE_W_VERIFY", "w-verify")
            .ok_or_else(|| {
                err("w-verify binary not found (pass --w-verify or set LYSE_W_VERIFY)")
            })?;
        let w_kuna_bin = discover_eval_bin(None, "LYSE_W_KUNA", "w-kuna");
        let kuna_bin = discover_kuna();
        let lyse_jail_bin = if cfg!(target_os = "linux") {
            discover_eval_bin(None, "LYSE_JAIL_BIN", "lyse-jail")
        } else {
            None
        };
        let sleigh_dir = discover_sleigh_dir(sleigh_override).ok_or_else(|| {
            err(
                "SLEIGH specs not found (pass --sleigh-dir, set LYSE_SLEIGH_DIR or \
                 GHIDRA_INSTALL_DIR, or build ghidra-sleigh-specs)",
            )
        })?;
        Ok(Self {
            mode,
            state_dir,
            lyse_bin,
            lyse_shim_bin,
            lyse_trust_bin,
            lyse_trustd_bin,
            lysed_bin,
            lyse_guest_bin,
            w_native_bin,
            w_verify_bin,
            w_kuna_bin,
            kuna_bin,
            lyse_jail_bin,
            sleigh_dir,
            pinned_cpu,
            keep_state,
        })
    }

    /// Collect paths of all lyse stack binaries for receipt SHA-256 hashing.
    pub fn binary_inventory(&self) -> Vec<(&'static str, PathBuf)> {
        let mut out = vec![
            ("lyse", self.lyse_bin.clone()),
            ("lyse-trust", self.lyse_trust_bin.clone()),
            ("lyse-trustd", self.lyse_trustd_bin.clone()),
            ("lysed", self.lysed_bin.clone()),
            ("lyse-guest", self.lyse_guest_bin.clone()),
            ("w-native", self.w_native_bin.clone()),
            ("w-verify", self.w_verify_bin.clone()),
        ];
        if let Some(p) = &self.lyse_shim_bin {
            out.push(("lyse-shim", p.clone()));
        }
        if let Some(p) = &self.w_kuna_bin {
            out.push(("w-kuna", p.clone()));
        }
        if let Some(p) = &self.kuna_bin {
            out.push(("kuna", p.clone()));
        }
        if let Some(p) = &self.lyse_jail_bin {
            out.push(("lyse-jail", p.clone()));
        }
        out
    }
}

/// Locate a binary checking explicit path, env var, `target/eval/{release,debug}`,
/// `target/{release,debug}`, `guest/target/{release,debug}`, current exe dir, and `PATH`.
pub fn discover_eval_bin(explicit: Option<&Path>, env_var: &str, name: &str) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return is_executable(p).then(|| p.to_path_buf());
    }
    if let Some(p) = env::var_os(env_var).filter(|v| !v.is_empty()) {
        let p = PathBuf::from(p);
        return is_executable(&p).then_some(p);
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    let root = repo_root();
    // Prioritize dedicated eval build directory (target/eval) over target/release.
    for sub in [
        "target/eval/release",
        "target/eval/debug",
        "guest/target/eval/release",
        "guest/target/eval/debug",
        "target/release",
        "target/debug",
        "guest/target/release",
        "guest/target/debug",
    ] {
        dirs.push(root.join(sub));
    }
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        dirs.push(dir.to_path_buf());
    }
    if let Some(path) = env::var_os("PATH") {
        dirs.extend(env::split_paths(&path));
    }
    dirs.into_iter()
        .map(|d| d.join(name))
        .find(|p| is_executable(p))
}

/// Default SLEIGH spec directory used by older local setups.
pub const LEGACY_SLEIGH_DIR: &str = "/tmp/lyse-sleigh-specs/Ghidra/Processors";

/// Locate a Ghidra `Processors` directory: explicit path, `$LYSE_SLEIGH_DIR`,
/// `/tmp/lyse-sleigh-specs`, `$GHIDRA_INSTALL_DIR/Ghidra/Processors`, then the
/// newest `/nix/store/*-ghidra-sleigh-specs-*` output (what `nix develop` sets).
/// An explicit path or `$LYSE_SLEIGH_DIR` is returned as given, even if missing,
/// so a wrong override fails loudly instead of silently picking another spec set.
pub fn discover_sleigh_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if let Some(p) = env::var_os("LYSE_SLEIGH_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(p));
    }
    let mut candidates = vec![PathBuf::from(LEGACY_SLEIGH_DIR)];
    if let Some(g) = env::var_os("GHIDRA_INSTALL_DIR").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(g).join("Ghidra/Processors"));
    }
    if let Some(p) = candidates.into_iter().find(|p| p.is_dir()) {
        return Some(p);
    }
    nix_store_sleigh_dir(Path::new("/nix/store"))
}

/// Newest `<store>/<hash>-ghidra-sleigh-specs-<version>/Ghidra/Processors`
/// (by version, then hash, for a deterministic choice).
fn nix_store_sleigh_dir(store: &Path) -> Option<PathBuf> {
    let mut found: Vec<(String, PathBuf)> = fs::read_dir(store)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let (hash, rest) = name.split_once('-')?;
            let version = rest.strip_prefix("ghidra-sleigh-specs-")?;
            if version.ends_with(".drv") {
                return None;
            }
            let dir = e.path().join("Ghidra/Processors");
            dir.is_dir().then(|| (format!("{version}\0{hash}"), dir))
        })
        .collect();
    found.sort();
    found.pop().map(|(_, p)| p)
}

/// Locate the optional `kuna` decompiler: `$LYSE_KUNA`, the standard target and
/// `PATH` search, then the Zword evaluation build in
/// `.work/zword-eval-vision/kuna-target/release/kuna`.
pub fn discover_kuna() -> Option<PathBuf> {
    discover_eval_bin(None, "LYSE_KUNA", "kuna").or_else(|| {
        let p = repo_root().join(".work/zword-eval-vision/kuna-target/release/kuna");
        is_executable(&p).then_some(p)
    })
}

/// Safe process-group kill without `unsafe` (`#![forbid(unsafe_code)]`).
/// Uses `/bin/sh`'s built-in `kill` so it works inside strict Nix sandboxes where
/// `/bin/kill` is absent.
pub fn kill_process_group(pgid: u32) {
    if pgid == 0 {
        return;
    }
    let arg = pgid.to_string();
    let _ = Command::new("/bin/sh")
        .args([
            "-c",
            "kill -KILL -- \"-$1\" 2>/dev/null || kill -9 \"-$1\" 2>/dev/null",
            "sh",
            &arg,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Run a command in its own process group (`CommandExt::process_group(0)`) with
/// hard wall-clock timeout and full process-group kill so orphaned descendants
/// can never keep stdout/stderr pipes open.
pub fn run_capture_pg(
    cmd: &mut Command,
    stdin: Option<&[u8]>,
    timeout: Duration,
) -> Result<Captured> {
    cmd.process_group(0)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let start = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| err(format!("cannot spawn {:?}: {e}", cmd.get_program())))?;
    let pgid = child.id();

    let writer = match (stdin, child.stdin.take()) {
        (Some(bytes), Some(mut pipe)) => {
            let data = bytes.to_vec();
            Some(thread::spawn(move || {
                let _ = pipe.write_all(&data);
                drop(pipe);
            }))
        }
        _ => None,
    };
    let mut out_pipe = child.stdout.take().ok_or_else(|| err("no stdout pipe"))?;
    let mut err_pipe = child.stderr.take().ok_or_else(|| err("no stderr pipe"))?;
    let out_t = thread::spawn(move || {
        let mut v = Vec::new();
        let _ = out_pipe.read_to_end(&mut v);
        v
    });
    let err_t = thread::spawn(move || {
        let mut v = Vec::new();
        let _ = err_pipe.read_to_end(&mut v);
        v
    });

    let mut timed_out = false;
    let status = loop {
        match child.try_wait()? {
            Some(s) => break Some(s),
            None if start.elapsed() >= timeout => {
                timed_out = true;
                kill_process_group(pgid);
                let _ = child.kill();
                break child.wait().ok();
            }
            None => thread::sleep(Duration::from_millis(5)),
        }
    };
    // Ensure any stray members of the process group are gone before joining pipes.
    kill_process_group(pgid);
    if let Some(w) = writer {
        let _ = w.join();
    }
    let stdout = out_t.join().unwrap_or_default();
    let stderr = err_t.join().unwrap_or_default();
    Ok(Captured {
        status: if timed_out { None } else { status },
        stdout,
        stderr,
        timed_out,
        elapsed: start.elapsed(),
    })
}

/// Running live `lyse-trustd` + `lysed` stack.
pub struct LyseStack {
    /// Effective configuration; in hermetic mode `cfg.state_dir` is the
    /// allocated `/tmp/le-<8hex>` directory.
    pub cfg: StackConfig,
    pub lysed_sock: PathBuf,
    pub trust_pub: PathBuf,
    pub effective_pinned_cpu: Option<u32>,
    trustd: Child,
    lysed: Child,
    seen_workspaces: BTreeSet<String>,
    pub start_ms: u64,
}

impl LyseStack {
    /// Initialize state and start `lyse-trustd` and `lysed`.
    ///
    /// Hermetic mode ignores `cfg.state_dir` as the state location and allocates
    /// `/tmp/le-<8hex>` instead (see the module docs); with `keep_state`, the
    /// requested path becomes a symlink to it so kept runs stay discoverable.
    pub fn start(mut cfg: StackConfig) -> Result<Self> {
        let t0 = Instant::now();
        if cfg.mode == TrustMode::Hermetic {
            let short = allocate_short_state_dir()?;
            if cfg.keep_state {
                if let Some(parent) = cfg.state_dir.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = std::os::unix::fs::symlink(&short, &cfg.state_dir);
            }
            cfg.state_dir = short;
        } else {
            fs::create_dir_all(&cfg.state_dir)?;
            let _ = fs::set_permissions(&cfg.state_dir, fs::Permissions::from_mode(0o700));
        }
        let state_dir = cfg.state_dir.clone();
        let cleanup = |state: &Path| {
            if !cfg.keep_state {
                make_tree_writable(state);
                let _ = fs::remove_dir_all(state);
            }
        };

        let run_dir = state_dir.join("run");
        fs::create_dir_all(&run_dir)?;
        fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700))?;
        let trust_sock = run_dir.join("trust.sock");
        let human_sock = run_dir.join("human.sock");
        let lysed_sock = run_dir.join("lysed.sock");
        let trust_pub = state_dir.join("trust.pub");
        for sock in [&trust_sock, &human_sock, &lysed_sock] {
            let len = sock.as_os_str().len();
            if len >= SUN_PATH_MAX {
                cleanup(&state_dir);
                return Err(err(format!(
                    "socket path {} is {len} bytes, over the {SUN_PATH_MAX}-byte sun_path limit",
                    sock.display()
                )));
            }
        }

        // 1. lyse-trust init
        let init_cap = run_capture_pg(
            Command::new(&cfg.lyse_trust_bin)
                .arg("init")
                .arg("--state")
                .arg(&state_dir)
                .arg("--trust-pub")
                .arg(&trust_pub),
            None,
            Duration::from_secs(30),
        )?;
        if !init_cap.ok() {
            cleanup(&state_dir);
            return Err(err(format!(
                "lyse-trust init failed (exit {}): {}",
                init_cap.code(),
                init_cap.stderr_lossy().trim()
            )));
        }

        // 2. Spawn lyse-trustd
        let (mut trustd_cmd, pinned_a) = command_with_cpu_pin(&cfg.lyse_trustd_bin, cfg.pinned_cpu);
        trustd_cmd
            .arg("--state")
            .arg(&state_dir)
            .arg("--trust-pub")
            .arg(&trust_pub)
            .arg("--trust-sock")
            .arg(&trust_sock)
            .arg("--human-sock")
            .arg(&human_sock)
            .args(["--publish-interval-ms", "5"]);
        if cfg.mode == TrustMode::Hermetic {
            trustd_cmd
                .args(["--zone2b", "local-process"])
                .arg("--w-verify")
                .arg(&cfg.w_verify_bin)
                .arg("--sleigh-dir")
                .arg(&cfg.sleigh_dir)
                .arg("--allow-single-uid-for-test");
            if cfg!(target_os = "linux")
                && let Some(jail) = &cfg.lyse_jail_bin
            {
                trustd_cmd.arg("--zone2b-jail").arg(jail);
            }
        }
        trustd_cmd
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let mut trustd = trustd_cmd.spawn().map_err(|e| {
            cleanup(&state_dir);
            err(format!("cannot spawn lyse-trustd: {e}"))
        })?;

        if let Err(e) = wait_for_socket(
            &trust_sock,
            &mut trustd,
            "lyse-trustd",
            Duration::from_secs(5),
        ) {
            kill_process_group(trustd.id());
            let _ = trustd.kill();
            let _ = trustd.wait();
            cleanup(&state_dir);
            return Err(e);
        }

        // 3. Spawn lysed
        let (mut lysed_cmd, pinned_b) = command_with_cpu_pin(&cfg.lysed_bin, cfg.pinned_cpu);
        lysed_cmd
            .arg("--state")
            .arg(&state_dir)
            .arg("--sock")
            .arg(&lysed_sock)
            .arg("--trust-sock")
            .arg(&trust_sock)
            .args(["--backend", "local-guest", "--allow-local-guest-for-test"])
            .arg("--lyse-guest")
            .arg(&cfg.lyse_guest_bin)
            .arg("--w-native")
            .arg(&cfg.w_native_bin);
        if let (Some(wk), Some(kb)) = (&cfg.w_kuna_bin, &cfg.kuna_bin) {
            // lysed hands w-kuna only `--sample`; w-kuna would then fall back to
            // /usr/bin/kuna, so bind the discovered kuna through a wrapper.
            match write_w_kuna_wrapper(&state_dir, wk, kb) {
                Ok(wrap) => {
                    lysed_cmd.arg("--w-kuna").arg(wrap);
                }
                Err(e) => {
                    kill_process_group(trustd.id());
                    let _ = trustd.kill();
                    let _ = trustd.wait();
                    cleanup(&state_dir);
                    return Err(e);
                }
            }
        }
        lysed_cmd
            .args(["--workers", "1", "--max-live-vms", "1", "--disable-bg-t3"])
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let mut lysed = lysed_cmd.spawn().map_err(|e| {
            kill_process_group(trustd.id());
            let _ = trustd.kill();
            let _ = trustd.wait();
            cleanup(&state_dir);
            err(format!("cannot spawn lysed: {e}"))
        })?;

        if let Err(e) = wait_for_socket(&lysed_sock, &mut lysed, "lysed", Duration::from_secs(5)) {
            kill_process_group(lysed.id());
            let _ = lysed.kill();
            let _ = lysed.wait();
            kill_process_group(trustd.id());
            let _ = trustd.kill();
            let _ = trustd.wait();
            cleanup(&state_dir);
            return Err(e);
        }

        let start_ms = t0.elapsed().as_millis() as u64;
        Ok(Self {
            cfg,
            lysed_sock,
            trust_pub,
            effective_pinned_cpu: pinned_a.or(pinned_b),
            trustd,
            lysed,
            seen_workspaces: BTreeSet::new(),
            start_ms,
        })
    }

    /// Run `lyse open <binary> --wait --timeout <secs>` and resolve the workspace
    /// directory directly from `<state>/ws/`. Returns `(workspace_slice_sha256, open_ms)`.
    pub fn open(&mut self, binary: &Path, timeout: Duration) -> Result<(String, u64)> {
        let secs = timeout.as_secs().max(1);
        let t0 = Instant::now();
        let mut cmd = Command::new(&self.cfg.lyse_bin);
        apply_single_core_env(&mut cmd);
        cmd.arg("open")
            .arg(binary)
            .arg("--wait")
            .arg("--timeout")
            .arg(secs.to_string())
            .env("LYSE_STATE", &self.cfg.state_dir)
            .env("LYSE_SOCK", &self.lysed_sock)
            .env("LYSE_TRUST_PUB", &self.trust_pub);
        let cap = run_capture_pg(&mut cmd, None, timeout + Duration::from_secs(5))?;
        let open_ms = t0.elapsed().as_millis() as u64;
        if cap.timed_out {
            return Err(err(format!("lyse open timed out after {secs}s")));
        }
        if !cap.ok() {
            return Err(err(format!(
                "lyse open failed (exit {}): {}",
                cap.code(),
                cap.stderr_lossy().trim()
            )));
        }
        let ws = self.resolve_new_workspace()?;
        Ok((ws, open_ms))
    }

    fn resolve_new_workspace(&mut self) -> Result<String> {
        let ws_root = self.cfg.state_dir.join("ws");
        let mut entries: Vec<String> = Vec::new();
        if let Ok(rd) = fs::read_dir(&ws_root) {
            for e in rd.flatten() {
                if e.path().is_dir()
                    && let Some(name) = e.file_name().to_str()
                {
                    entries.push(name.to_string());
                }
            }
        }
        entries.sort();
        // Prefer any newly created workspace entry; if reopening an identical binary,
        // fall back to the single entry in `<S>/ws/`.
        if let Some(new_ws) = entries
            .iter()
            .find(|w| !self.seen_workspaces.contains(*w))
            .cloned()
        {
            self.seen_workspaces.insert(new_ws.clone());
            return Ok(new_ws);
        }
        if entries.len() == 1 {
            let ws = entries.remove(0);
            self.seen_workspaces.insert(ws.clone());
            return Ok(ws);
        }
        Err(err(format!(
            "cannot resolve workspace under {}: found {} entries ({:?})",
            ws_root.display(),
            entries.len(),
            entries
        )))
    }

    /// Run `lyse claim transfer --from <v1_ws> --to <v2_ws>` for Axis 4b warm Session 2.
    pub fn transfer_claims(
        &self,
        from_ws: &str,
        to_ws: &str,
        timeout: Duration,
    ) -> Result<Captured> {
        let mut cmd = Command::new(&self.cfg.lyse_bin);
        apply_single_core_env(&mut cmd);
        cmd.args(["claim", "transfer", "--from", from_ws, "--to", to_ws])
            .env("LYSE_STATE", &self.cfg.state_dir)
            .env("LYSE_SOCK", &self.lysed_sock)
            .env("LYSE_TRUST_PUB", &self.trust_pub)
            .env("LYSE_WS", to_ws);
        run_capture_pg(&mut cmd, None, timeout)
    }

    /// True when both `lyse-trustd` and `lysed` are still alive.
    pub fn health(&mut self) -> bool {
        matches!(self.trustd.try_wait(), Ok(None)) && matches!(self.lysed.try_wait(), Ok(None))
    }

    /// Root PIDs of the backend daemons for RSS/CPU tree sampling.
    pub fn backend_pids(&self) -> Vec<u32> {
        vec![self.trustd.id(), self.lysed.id()]
    }

    /// Environment variables passed to `lyse` / `lyse-shim` arm scripts.
    pub fn env_vars(&self, ws: Option<&str>) -> Vec<(String, String)> {
        let mut vars = vec![
            (
                "LYSE_STATE".into(),
                self.cfg.state_dir.display().to_string(),
            ),
            (
                "LYSE_TRUST_PUB".into(),
                self.trust_pub.display().to_string(),
            ),
            ("LYSE_SOCK".into(), self.lysed_sock.display().to_string()),
            ("LYSE_BIN".into(), self.cfg.lyse_bin.display().to_string()),
        ];
        if let Some(w) = ws {
            vars.push(("LYSE_WS".into(), w.to_string()));
        }
        if let Some(shim) = &self.cfg.lyse_shim_bin {
            vars.push(("LYSE_SHIM_BIN".into(), shim.display().to_string()));
        }
        vars
    }
}

impl Drop for LyseStack {
    fn drop(&mut self) {
        kill_process_group(self.lysed.id());
        let _ = self.lysed.kill();
        let _ = self.lysed.wait();

        kill_process_group(self.trustd.id());
        let _ = self.trustd.kill();
        let _ = self.trustd.wait();

        if !self.cfg.keep_state {
            make_tree_writable(&self.cfg.state_dir);
            let _ = fs::remove_dir_all(&self.cfg.state_dir);
        }
    }
}

/// macOS `sun_path` capacity (Linux allows 108); paths must be shorter.
const SUN_PATH_MAX: usize = 104;

/// Write `<state>/w-kuna.sh`, which runs `w-kuna --kuna-bin <kuna> "$@"`.
fn write_w_kuna_wrapper(state: &Path, w_kuna: &Path, kuna: &Path) -> Result<PathBuf> {
    let path = state.join("w-kuna.sh");
    let body = format!(
        "#!/bin/sh\nexec {} --kuna-bin {} \"$@\"\n",
        shell_quote(&w_kuna.to_string_lossy()),
        shell_quote(&kuna.to_string_lossy())
    );
    fs::write(&path, body)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Create a fresh `/tmp/le-<8hex>` state directory with mode `0700`.
fn allocate_short_state_dir() -> Result<PathBuf> {
    for _ in 0..8 {
        let p = PathBuf::from(format!("/tmp/le-{}", hex(&random_bytes(4)?)));
        match fs::create_dir(&p) {
            Ok(()) => {
                fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
                return Ok(p);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(err(format!("cannot create {}: {e}", p.display()))),
        }
    }
    Err(err(
        "cannot allocate a unique /tmp/le-<8hex> state directory",
    ))
}

fn wait_for_socket(sock: &Path, child: &mut Child, label: &str, deadline: Duration) -> Result<()> {
    let start = Instant::now();
    while start.elapsed() < deadline {
        if sock.exists() {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            let mut err_text = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                let _ = pipe.read_to_string(&mut err_text);
            }
            return Err(err(format!(
                "{label} exited early ({status}) before creating {}: {}",
                sock.display(),
                err_text.trim()
            )));
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(err(format!(
        "{label} did not create {} within {} ms",
        sock.display(),
        deadline.as_millis()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_state_dir_keeps_cli_socket_below_sun_path_limit() {
        let state = allocate_short_state_dir().unwrap();
        let name = state.file_name().unwrap().to_str().unwrap().to_string();
        assert!(name.starts_with("le-") && name.len() == 11, "{name}");
        let mode = fs::metadata(&state).unwrap().permissions().mode() & 0o777;
        // lyse-cli derives the daemon socket from LYSE_STATE alone.
        let sock = state.join("run").join("lysed.sock");
        let len = sock.as_os_str().len();
        fs::remove_dir_all(&state).unwrap();
        assert_eq!(mode, 0o700);
        assert_eq!(len, 31, "{}", sock.display());
        assert!(len < SUN_PATH_MAX);
    }

    #[test]
    fn w_kuna_wrapper_binds_kuna_bin_and_forwards_args() {
        let tmp = crate::util::TempDir::new("w-kuna-wrap").unwrap();
        let fake_w_kuna = tmp.path().join("fake-w-kuna.sh");
        fs::write(&fake_w_kuna, "#!/bin/sh\nprintf '%s\\n' \"$*\"\n").unwrap();
        fs::set_permissions(&fake_w_kuna, fs::Permissions::from_mode(0o700)).unwrap();
        let wrap =
            write_w_kuna_wrapper(tmp.path(), &fake_w_kuna, Path::new("/opt/it's/kuna")).unwrap();
        let out = Command::new(&wrap)
            .args(["--sample", "/x y"])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "--kuna-bin /opt/it's/kuna --sample /x y\n"
        );
    }

    #[test]
    fn nix_store_sleigh_dir_picks_newest_output_and_skips_drvs() {
        let tmp = crate::util::TempDir::new("sleigh-discovery").unwrap();
        let store = tmp.path();
        for name in [
            "aaaa-ghidra-sleigh-specs-11.0",
            "bbbb-ghidra-sleigh-specs-12.1.4",
            "cccc-ghidra-sleigh-specs-12.1.4.drv",
            "dddd-something-else",
        ] {
            fs::create_dir_all(store.join(name).join("Ghidra/Processors")).unwrap();
        }
        assert_eq!(
            nix_store_sleigh_dir(store),
            Some(store.join("bbbb-ghidra-sleigh-specs-12.1.4/Ghidra/Processors"))
        );
        assert_eq!(nix_store_sleigh_dir(&store.join("missing")), None);
    }

    /// Run the stack's `lyse` CLI the way the `lyse` arm does (env from [`LyseStack::env_vars`]).
    fn lyse(st: &LyseStack, ws: &str, args: &[&str]) -> (bool, String, String) {
        let mut cmd = Command::new(&st.cfg.lyse_bin);
        cmd.args(args);
        for (k, v) in st.env_vars(Some(ws)) {
            cmd.env(k, v);
        }
        let cap = run_capture_pg(&mut cmd, None, Duration::from_secs(180)).unwrap();
        (
            cap.ok(),
            String::from_utf8_lossy(&cap.stdout).into_owned(),
            cap.stderr_lossy(),
        )
    }

    /// End to end over a live hermetic stack (`lyse-trustd` with the local-process
    /// `w-verify` runner, `lysed` with the local-guest backend): `lyse open --wait`,
    /// `lyse claim impl` with the true source, then `lyse check --mode equiv --wait`
    /// must return a pass attestation that verifies against the stack's trust.pub
    /// and carries the degraded isolation tier.
    #[test]
    #[ignore = "live stack: needs `just eval-build`, SLEIGH specs, and LYSE_EVAL_CORPUS_DIR (.#corpus/bin)"]
    fn live_stack_claim_impl_check_equiv_returns_signed_degraded_pass() {
        let corpus = env::var_os("LYSE_EVAL_CORPUS_DIR")
            .map(PathBuf::from)
            .expect(
                "set LYSE_EVAL_CORPUS_DIR=$(nix build --no-link --print-out-paths .#corpus)/bin",
            );
        let bin = corpus.join("elf-x86_64-verify");
        let va = crate::eval::elf_symbol(&fs::read(&bin).unwrap(), "add_xor")
            .expect("add_xor symbol in elf-x86_64-verify");
        let requested = crate::util::TempDir::new("live-stack").unwrap();
        let cfg = StackConfig::discover(
            requested.path().join("lyse-state"),
            TrustMode::Hermetic,
            None,
            None,
            None,
            None,
            false,
        )
        .unwrap();
        let mut st = LyseStack::start(cfg).unwrap();
        let state = st.cfg.state_dir.clone();
        assert!(
            state.to_string_lossy().starts_with("/tmp/le-"),
            "{}",
            state.display()
        );
        assert_eq!(st.lysed_sock, state.join("run/lysed.sock"));
        assert!(st.health());

        let (ws, _) = st.open(&bin, Duration::from_secs(120)).unwrap();
        let va_hex = format!("0x{va:x}");
        let src = "#include <stdint.h>\n\
                   uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33ULL; }\n";
        let (ok, out, errs) = lyse(&st, &ws, &["claim", "impl", &va_hex, src, "--wait"]);
        assert!(ok, "claim impl: {out} {errs}");
        let (ok, out, errs) = lyse(
            &st,
            &ws,
            &[
                "q",
                "SELECT id FROM claims.claim WHERE kind = 'impl' ORDER BY id DESC LIMIT 1",
            ],
        );
        assert!(ok, "q claims: {out} {errs}");
        // Result rows come first; the trailing `# lyse gen=...` line is a status footer.
        let claim_id = out
            .lines()
            .map(str::trim)
            .find(|t| !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()))
            .unwrap_or_else(|| panic!("no claim id in {out:?}"))
            .to_string();

        let (ok, out, errs) = lyse(&st, &ws, &["check", &claim_id, "--mode", "equiv", "--wait"]);
        eprintln!("lyse check {claim_id} --mode equiv --wait:\n{out}{errs}");
        assert!(ok, "check: {out} {errs}");
        let att = out
            .split_whitespace()
            .find_map(|t| t.strip_prefix("att@"))
            .unwrap_or_else(|| panic!("no attestation in {out:?}"))
            .to_string();
        assert!(out.contains("verdict=pass"), "{out}");

        // `lyse view att@ID` always re-verifies the Ed25519 signature (exit 9 on mismatch).
        let (ok, out, errs) = lyse(&st, &ws, &["view", &format!("att@{att}")]);
        eprintln!("lyse view att@{att}:\n{out}{errs}");
        assert!(ok, "view att: {out} {errs}");
        assert!(out.contains("signature=verified"), "{out}");
        assert!(out.contains("verdict=pass"), "{out}");
        assert!(
            out.contains("isolation_tier=process-jailed-degraded"),
            "{out}"
        );
        assert!(st.health());

        drop(st);
        assert!(!state.exists(), "Drop must remove {}", state.display());
    }

    #[test]
    fn run_capture_pg_kills_background_child_group_on_timeout() {
        // Spawns a grandchild sleeper holding stdout open; process-group kill must not hang!
        let t0 = Instant::now();
        let cap = run_capture_pg(
            Command::new("/bin/sh").args(["-c", "(sleep 30) & wait"]),
            None,
            Duration::from_millis(120),
        )
        .unwrap();
        assert!(cap.timed_out);
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "hung waiting on leaked pipe: {:?}",
            t0.elapsed()
        );
    }
}
