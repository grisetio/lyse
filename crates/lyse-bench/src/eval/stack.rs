//! Hermetic live `lysed` + `lyse-trustd` + `w-verify` stack for `lyse` and
//! `lyse-shim` evaluation arms (zero `unsafe`).
//!
//! Matches Track 2A's exact `lyse-trustd` local-verify flags:
//! - `lyse-trust init --state <S> --trust-pub <S>/trust.pub`
//! - `lyse-trustd --state <S> --trust-pub <S>/trust.pub --trust-sock <S>/run/trust.sock
//!     --human-sock <S>/run/human.sock --publish-interval-ms 5 --zone2b local-process
//!     --w-verify <w-verify> --sleigh-dir <sleigh-dir> --allow-single-uid-for-test
//!     [--zone2b-jail <lyse-jail>] [--clang <clang> --lld <ld.lld>]`; the
//!   toolchain also goes in `LYSE_VERIFY_CLANG` / `LYSE_VERIFY_LLD`, and the flags
//!   are passed only when `lyse-trustd --help` advertises them
//! - `lysed --state <S> --sock <S>/run/lysed.sock --trust-sock <S>/run/trust.sock
//!     --backend local-guest --allow-local-guest-for-test --lyse-guest <lyse-guest>
//!     --w-native <w-native> [--w-kuna <w-kuna> --kuna-bin <kuna>] [--w-dex <w-dex>]
//!     [--w-apple <w-apple>] [--w-ghidra <w-ghidra> [--w-ghidra-arg <arg>]...]
//!     --workers 1 --max-live-vms 1 --disable-bg-t3` (T2 stays lazy: no `--bg-t2`;
//!   T3 runs only on an explicit `--t3` or the automatic T2 -> T3 fallback)
//!
//! `lyse` always connects to `<LYSE_STATE>/run/lysed.sock`, so the sockets must
//! live under the state directory. In hermetic mode the state directory itself
//! is `/tmp/le-<8hex>`, which keeps `<S>/run/lysed.sock` at 31 bytes, far below
//! macOS's 104-byte `sun_path` limit. Every child runs in its own process group
//! (`CommandExt::process_group(0)`) killed with `/bin/sh`'s built-in `kill -KILL -- -<pgid>`.

use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::rss::{apply_single_core_env, command_with_cpu_pin};
use crate::util::{
    Captured, Result, err, hex, is_executable, make_tree_writable, random_bytes, repo_root, which,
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
    pub w_dex_bin: Option<PathBuf>,
    pub w_apple_bin: Option<PathBuf>,
    /// Optional Ghidra T3 worker. `lysed` gets `--w-ghidra`, but background T3 stays
    /// off (`--disable-bg-t3`): Ghidra runs only on an explicit `--t3` request or the
    /// automatic T2 -> T3 fallback.
    pub w_ghidra_bin: Option<PathBuf>,
    /// Extra `w-ghidra` arguments from `LYSE_W_GHIDRA_ARGS`, forwarded one per
    /// `--w-ghidra-arg`.
    pub w_ghidra_args: Vec<String>,
    pub lyse_jail_bin: Option<PathBuf>,
    pub sleigh_dir: PathBuf,
    /// Freestanding x86-64 `clang` and `ld.lld` for `w-verify` `impl` claims, handed to
    /// `lyse-trustd` ([`trustd_toolchain_args`]).
    pub verify_clang: Option<PathBuf>,
    pub verify_lld: Option<PathBuf>,
    pub pinned_cpu: Option<u32>,
    pub keep_state: bool,
    /// `--eager`: eager whole-binary T2 preanalysis. `lysed` runs with `--bg-t2`, and
    /// `lyse open` gets `--preanalyze` when the CLI offers it. Default `false`: T2 stays
    /// lazy (a cold `lyse view` miss decompiles on demand).
    pub eager: bool,
}

impl StackConfig {
    /// Discover binaries from explicit overrides, env vars, `target/eval/{release,debug}`,
    /// `target/{release,debug}`, `guest/target/{release,debug}`, and `PATH`.
    /// `verify_clang` and `verify_lld` come from [`discover_verify_clang`] and
    /// [`discover_lld`], resolved once per run by the caller.
    #[allow(clippy::too_many_arguments)]
    pub fn discover(
        state_dir: PathBuf,
        mode: TrustMode,
        w_native_override: Option<&Path>,
        w_verify_override: Option<&Path>,
        sleigh_override: Option<&Path>,
        verify_clang: Option<PathBuf>,
        verify_lld: Option<PathBuf>,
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
        let w_dex_bin = discover_eval_bin(None, "LYSE_W_DEX", "w-dex");
        let w_apple_bin = discover_eval_bin(None, "LYSE_W_APPLE", "w-apple");
        let w_ghidra_bin = discover_eval_bin(None, "LYSE_W_GHIDRA", "w-ghidra");
        let w_ghidra_args = split_w_ghidra_args(env::var("LYSE_W_GHIDRA_ARGS").ok().as_deref());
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
        if !is_sleigh_processors_dir(&sleigh_dir) {
            return Err(err(format!(
                "SLEIGH specs at {} lack x86/data/languages/x86.ldefs (expected a Ghidra \
                 Processors directory)",
                sleigh_dir.display()
            )));
        }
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
            w_dex_bin,
            w_apple_bin,
            w_ghidra_bin,
            w_ghidra_args,
            lyse_jail_bin,
            sleigh_dir,
            verify_clang,
            verify_lld,
            pinned_cpu,
            keep_state,
            eager: false,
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
        if let Some(p) = &self.w_dex_bin {
            out.push(("w-dex", p.clone()));
        }
        if let Some(p) = &self.w_apple_bin {
            out.push(("w-apple", p.clone()));
        }
        if let Some(p) = &self.w_ghidra_bin {
            out.push(("w-ghidra", p.clone()));
        }
        if let Some(p) = &self.kuna_bin {
            out.push(("kuna", p.clone()));
        }
        if let Some(p) = &self.lyse_jail_bin {
            out.push(("lyse-jail", p.clone()));
        }
        if let Some(p) = &self.verify_clang {
            out.push(("verify-clang", p.clone()));
        }
        if let Some(p) = &self.verify_lld {
            out.push(("verify-lld", p.clone()));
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

/// True when `dir` is a Ghidra `Processors` directory with the x86 language
/// definitions `w-verify` loads (`x86/data/languages/x86.ldefs`).
pub fn is_sleigh_processors_dir(dir: &Path) -> bool {
    dir.join("x86/data/languages/x86.ldefs").is_file()
}

/// Locate a Ghidra `Processors` directory: explicit path, `$LYSE_SLEIGH_DIR`,
/// `/tmp/lyse-sleigh-specs`, `$GHIDRA_INSTALL_DIR/Ghidra/Processors`, then the
/// newest `/nix/store/*-ghidra-sleigh-specs-*` output (what `nix develop` sets).
/// Discovered candidates must pass [`is_sleigh_processors_dir`]. An explicit path or
/// `$LYSE_SLEIGH_DIR` is returned as given, even if missing, so a wrong override
/// fails loudly instead of silently picking another spec set.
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
    if let Some(p) = candidates.into_iter().find(|p| is_sleigh_processors_dir(p)) {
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
            is_sleigh_processors_dir(&dir).then(|| (format!("{version}\0{hash}"), dir))
        })
        .collect();
    found.sort();
    found.pop().map(|(_, p)| p)
}

/// Locate `ld.lld`: explicit path, `$LYSE_VERIFY_LLD`, `$LYSE_LLD`, the newest
/// `/nix/store/*-verify-toolchain*/bin/ld.lld` (`.#verify-toolchain`), `ld.lld` on
/// `PATH`, an `ld.lld` beside `clang` (or beside the unwrapped compiler a Nix `clang`
/// wrapper script execs), then the newest `/nix/store/*-lld-<version>/bin/ld.lld`.
/// Store outputs must be executables of this host's format ([`is_host_executable`]),
/// so a Linux ELF `ld.lld` in a shared macOS store is never picked.
/// An explicit path or an environment override is returned as given, even if missing,
/// so a wrong override fails loudly instead of silently picking another linker.
pub fn discover_lld(explicit: Option<&Path>, clang: &Path) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    for var in ["LYSE_VERIFY_LLD", "LYSE_LLD"] {
        if let Some(p) = env::var_os(var).filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(p));
        }
    }
    let store = Path::new(NIX_STORE);
    nix_store_verify_toolchain_bins(store, "ld.lld")
        .into_iter()
        .next()
        .or_else(|| which("ld.lld").filter(|p| runs_on_host(p)))
        .or_else(|| sibling_lld(clang))
        .or_else(|| nix_store_lld(store))
}

/// The Nix store scanned for toolchain outputs.
const NIX_STORE: &str = "/nix/store";

/// What [`discover_verify_clang`] resolved: an x86-64 ELF freestanding compiler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyClang {
    pub path: PathBuf,
    /// Where it came from (`--verify-clang`, `$LYSE_VERIFY_CLANG`, `verify-toolchain`,
    /// `nix-store`, `PATH`), for run notes.
    pub source: &'static str,
}

/// Locate a host-runnable, unwrapped LLVM `clang` that builds freestanding x86-64
/// ELF objects for `w-verify`: explicit path, `$LYSE_VERIFY_CLANG`, the newest
/// `/nix/store/*-verify-toolchain*/bin/clang`, the newest unwrapped
/// `/nix/store/<hash>-clang-<version>/bin/clang` (host Mach-O or ELF, never a `#!`
/// wrapper script), then `clang` on `PATH`.
///
/// Every candidate must pass [`probe_verify_clang`]
/// (`--target=x86_64-unknown-linux-gnu -ffreestanding -nostdinc -c` on a one-line C
/// file). An explicit path or `$LYSE_VERIFY_CLANG` that fails the probe is an error,
/// not a reason to fall back to another compiler.
pub fn discover_verify_clang(explicit: Option<&Path>) -> std::result::Result<VerifyClang, String> {
    discover_verify_clang_in(explicit, Path::new(NIX_STORE))
}

fn discover_verify_clang_in(
    explicit: Option<&Path>,
    store: &Path,
) -> std::result::Result<VerifyClang, String> {
    let overrides = [
        (explicit.map(Path::to_path_buf), "--verify-clang"),
        (
            env::var_os("LYSE_VERIFY_CLANG")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            "$LYSE_VERIFY_CLANG",
        ),
    ];
    for (p, source) in overrides {
        if let Some(p) = p {
            return probe_verify_clang(&p)
                .map(|()| VerifyClang {
                    path: p.clone(),
                    source,
                })
                .map_err(|e| format!("{source} {}: {e}", p.display()));
        }
    }
    let mut tried = Vec::new();
    let candidates = nix_store_verify_toolchain_bins(store, "clang")
        .into_iter()
        .map(|p| (p, "verify-toolchain"))
        .chain(
            nix_store_clangs(store)
                .into_iter()
                .map(|p| (p, "nix-store")),
        )
        .chain(which("clang").map(|p| (p, "PATH")));
    for (p, source) in candidates {
        match probe_verify_clang(&p) {
            Ok(()) => return Ok(VerifyClang { path: p, source }),
            Err(e) => tried.push(format!("{}: {e}", p.display())),
        }
    }
    Err(if tried.is_empty() {
        "no clang found (set LYSE_VERIFY_CLANG or build .#verify-toolchain)".into()
    } else {
        format!(
            "no clang builds freestanding x86-64 ELF objects ({})",
            tried.join("; ")
        )
    })
}

/// Compile `int lyse_verify_probe(int x) { return x * 3 + 1; }` with
/// `--target=x86_64-unknown-linux-gnu -ffreestanding -nostdinc -c` and check that the
/// output is an x86-64 ELF relocatable object. Ambient Nix compiler flags are removed,
/// as `w-verify` and the scorer do.
pub fn probe_verify_clang(clang: &Path) -> std::result::Result<(), String> {
    if clang.components().count() > 1 && !is_executable(clang) {
        return Err("not an executable file".into());
    }
    let tmp = crate::util::TempDir::new("clang-probe").map_err(|e| e.to_string())?;
    let src = tmp.path().join("probe.c");
    let obj = tmp.path().join("probe.o");
    fs::write(&src, "int lyse_verify_probe(int x) { return x * 3 + 1; }\n")
        .map_err(|e| e.to_string())?;
    let cap = run_capture_pg(
        Command::new(clang)
            .env_remove("NIX_CFLAGS_COMPILE")
            .env_remove("NIX_LDFLAGS")
            .args([
                "--target=x86_64-unknown-linux-gnu",
                "-ffreestanding",
                "-nostdinc",
                "-c",
            ])
            .arg(&src)
            .arg("-o")
            .arg(&obj),
        None,
        Duration::from_secs(30),
        None,
    )
    .map_err(|e| e.to_string())?;
    if !cap.ok() {
        let msg = cap.stderr_lossy();
        let first = msg.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
        return Err(format!(
            "probe compile failed (exit {}): {}",
            cap.code(),
            first.trim()
        ));
    }
    let head = read_head(&obj, 20).unwrap_or_default();
    // ELF64, little-endian, ET_REL (1), EM_X86_64 (62).
    if head.len() == 20
        && head.starts_with(b"\x7fELF")
        && head[4] == 2
        && head[5] == 1
        && head[16..18] == [1, 0]
        && head[18..20] == [62, 0]
    {
        Ok(())
    } else {
        Err("probe output is not an x86-64 ELF relocatable object".into())
    }
}

/// First `n` bytes of `p` (fewer if the file is shorter). Reads only the head, so
/// checking a 100 MiB compiler costs one small read.
fn read_head(p: &Path, n: usize) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(n);
    fs::File::open(p)
        .ok()?
        .take(n as u64)
        .read_to_end(&mut buf)
        .ok()?;
    Some(buf)
}

/// True when the executable header `head` is a format this host's kernel runs
/// natively: Mach-O (thin `0xfeedfacf` either byte order, or fat `0xcafebabe`) on
/// macOS; ELF for this host's machine type on Linux.
fn is_host_exec_header(head: &[u8]) -> bool {
    if cfg!(target_os = "macos") {
        head.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
            || head.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
            || head.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
    } else if cfg!(target_os = "linux") {
        // e_machine at offset 18 (little-endian hosts only, which covers both).
        let machine = match std::env::consts::ARCH {
            "x86_64" => Some(62u16),
            "aarch64" => Some(183),
            "riscv64" => Some(243),
            _ => None,
        };
        head.starts_with(b"\x7fELF")
            && head.len() >= 20
            && machine.is_none_or(|m| u16::from_le_bytes([head[18], head[19]]) == m)
    } else {
        false
    }
}

/// An executable binary of this host's format (never a script, never a foreign ELF
/// or Mach-O). See [`is_host_exec_header`].
pub fn is_host_executable(p: &Path) -> bool {
    is_executable(p) && read_head(p, 20).is_some_and(|h| is_host_exec_header(&h))
}

/// [`is_host_executable`], or an executable `#!` script (which the host also runs).
fn runs_on_host(p: &Path) -> bool {
    is_executable(p)
        && read_head(p, 20).is_some_and(|h| h.starts_with(b"#!") || is_host_exec_header(&h))
}

/// `<store>/<hash>-*verify-toolchain*/bin/<name>` outputs that run on this host,
/// newest version first (then by hash, for a deterministic order).
fn nix_store_verify_toolchain_bins(store: &Path, name: &str) -> Vec<PathBuf> {
    let mut found: Vec<(Vec<u64>, String, PathBuf)> = fs::read_dir(store)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let dir = e.file_name().into_string().ok()?;
            let (hash, rest) = dir.split_once('-')?;
            let at = rest.find("verify-toolchain")?;
            if rest.ends_with(".drv") {
                return None;
            }
            let bin = e.path().join("bin").join(name);
            is_host_executable(&bin).then(|| {
                (
                    version_key(&rest[at + "verify-toolchain".len()..]),
                    hash.to_string(),
                    bin,
                )
            })
        })
        .collect();
    found.sort();
    found.into_iter().rev().map(|(_, _, p)| p).collect()
}

/// Unwrapped `<store>/<hash>-clang-<version>/bin/clang` outputs (no `-lib`, `-dev`,
/// `-wrapper` or other suffix) that are host executables, newest version first.
fn nix_store_clangs(store: &Path) -> Vec<PathBuf> {
    let mut found: Vec<(Vec<u64>, String, PathBuf)> = fs::read_dir(store)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let (hash, rest) = name.split_once('-')?;
            let version = rest.strip_prefix("clang-")?;
            if !version.starts_with(|c: char| c.is_ascii_digit())
                || !version.chars().all(|c| c.is_ascii_digit() || c == '.')
            {
                return None;
            }
            let bin = e.path().join("bin/clang");
            is_host_executable(&bin).then(|| (version_key(version), hash.to_string(), bin))
        })
        .collect();
    found.sort();
    found.into_iter().rev().map(|(_, _, p)| p).collect()
}

/// `ld.lld` in the directory of `clang`, of its resolved symlink target, or of a
/// compiler named inside it when it is a wrapper script (`#!`).
fn sibling_lld(clang: &Path) -> Option<PathBuf> {
    let clang = if clang.components().count() == 1 {
        which(&clang.to_string_lossy())?
    } else {
        clang.to_path_buf()
    };
    let name = clang.file_name()?.to_string_lossy().into_owned();
    let mut compilers = vec![clang.clone()];
    if let Ok(real) = fs::canonicalize(&clang) {
        compilers.push(real);
    }
    for c in compilers.clone() {
        let Ok(bytes) = fs::read(&c) else { continue };
        if !bytes.starts_with(b"#!") {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        let suffix = format!("/bin/{name}");
        compilers.extend(
            text.split(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | ';' | '='))
                .filter(|t| t.starts_with('/') && t.ends_with(&suffix))
                .map(PathBuf::from),
        );
    }
    compilers
        .iter()
        .filter_map(|c| c.parent())
        .map(|d| d.join("ld.lld"))
        .find(|p| runs_on_host(p))
}

/// Newest `<store>/<hash>-lld-<version>/bin/ld.lld` (by numeric version, then hash)
/// that is an executable of this host's format ([`is_host_executable`]).
fn nix_store_lld(store: &Path) -> Option<PathBuf> {
    let mut found: Vec<(Vec<u64>, String, PathBuf)> = fs::read_dir(store)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let (hash, rest) = name.split_once('-')?;
            let version = rest.strip_prefix("lld-")?;
            if version.ends_with(".drv") || !version.starts_with(|c: char| c.is_ascii_digit()) {
                return None;
            }
            let bin = e.path().join("bin/ld.lld");
            is_host_executable(&bin).then(|| (version_key(version), hash.to_string(), bin))
        })
        .collect();
    found.sort();
    found.pop().map(|(_, _, p)| p)
}

/// Numeric fields of a version string (`21.1.8` -> `[21, 1, 8]`), for ordering.
fn version_key(v: &str) -> Vec<u64> {
    v.split(|c: char| !c.is_ascii_digit())
        .filter(|f| !f.is_empty())
        .map(|f| f.parse().unwrap_or(0))
        .collect()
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

/// How long the output pipes may stay open after the child exited normally before
/// the process group is killed (a leaked descendant holding them would hang the join).
const PIPE_GRACE: Duration = Duration::from_millis(200);

/// Run a command in its own process group (`CommandExt::process_group(0)`) with
/// hard wall-clock timeout and process-group kill so orphaned descendants can
/// never keep stdout/stderr pipes open.
///
/// `on_spawn` receives the child's PID right after spawn (for example to register
/// it with an [`super::rss::RssSampler`]). After a normal exit the group is killed
/// only if the pipes stay open past [`PIPE_GRACE`]; after a timeout or a signal it
/// is always killed.
pub fn run_capture_pg(
    cmd: &mut Command,
    stdin: Option<&[u8]>,
    timeout: Duration,
    on_spawn: Option<&(dyn Fn(u32) + Sync)>,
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
    if let Some(f) = on_spawn {
        f(pgid);
    }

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
    let out_pipe = child.stdout.take().ok_or_else(|| err("no stdout pipe"))?;
    let err_pipe = child.stderr.take().ok_or_else(|| err("no stderr pipe"))?;
    let out_rx = read_pipe(out_pipe);
    let err_rx = read_pipe(err_pipe);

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
            None => thread::sleep(Duration::from_millis(1)),
        }
    };
    // A normal exit (an exit code, not a signal) needs no group kill unless a
    // leftover member keeps a pipe open.
    let mut killed = timed_out || !status.is_some_and(|s| s.code().is_some());
    if killed {
        kill_process_group(pgid);
    }
    let mut collect = |rx: mpsc::Receiver<Vec<u8>>| -> Vec<u8> {
        if !killed {
            match rx.recv_timeout(PIPE_GRACE) {
                Ok(v) => return v,
                Err(mpsc::RecvTimeoutError::Disconnected) => return Vec::new(),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    kill_process_group(pgid);
                    killed = true;
                }
            }
        }
        rx.recv().unwrap_or_default()
    };
    let stdout = collect(out_rx);
    let stderr = collect(err_rx);
    if let Some(w) = writer {
        // A leftover member may hold stdin open without reading it.
        if !killed && !w.is_finished() {
            kill_process_group(pgid);
        }
        let _ = w.join();
    }
    Ok(Captured {
        status: if timed_out { None } else { status },
        stdout,
        stderr,
        timed_out,
        elapsed: start.elapsed(),
    })
}

/// Read `pipe` to EOF on a thread; the bytes arrive on the returned channel.
fn read_pipe(mut pipe: impl Read + Send + 'static) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut v = Vec::new();
        let _ = pipe.read_to_end(&mut v);
        let _ = tx.send(v);
    });
    rx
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
    /// `lyse open --help` lists `--preanalyze` (probed only when `cfg.eager`).
    open_preanalyze: bool,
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
            None,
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
            for (k, v) in trustd_toolchain_env(&cfg) {
                trustd_cmd.env(k, v);
            }
            trustd_cmd.args(trustd_toolchain_args(
                &cfg,
                &trustd_help_text(&cfg.lyse_trustd_bin),
            ));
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
            .args(lysed_args(&cfg, &state_dir, &lysed_sock, &trust_sock))
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        #[cfg(target_os = "macos")]
        lysed_cmd
            .env("MallocSpaceEfficient", "1")
            .env("MallocLargeCache", "0");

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

        let open_preanalyze = cfg.eager && lyse_open_offers_preanalyze(&cfg.lyse_bin);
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
            open_preanalyze,
        })
    }

    /// Run `lyse open <binary> --wait --timeout <secs>` and resolve the workspace
    /// directory directly from `<state>/ws/`. Returns `(workspace_slice_sha256, open_ms)`.
    pub fn open(&mut self, binary: &Path, timeout: Duration) -> Result<(String, u64)> {
        let secs = timeout.as_secs().max(1);
        let t0 = Instant::now();
        let mut cmd = Command::new(&self.cfg.lyse_bin);
        apply_single_core_env(&mut cmd);
        cmd.arg("open").arg(binary);
        if self.open_preanalyze {
            cmd.arg("--preanalyze");
        }
        cmd.arg("--wait")
            .arg("--timeout")
            .arg(secs.to_string())
            .env("LYSE_STATE", &self.cfg.state_dir)
            .env("LYSE_SOCK", &self.lysed_sock)
            .env("LYSE_TRUST_PUB", &self.trust_pub);
        let cap = run_capture_pg(&mut cmd, None, timeout + Duration::from_secs(5), None)?;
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
        run_capture_pg(&mut cmd, None, timeout, None)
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

/// `lysed` arguments for the eval stack.
///
/// `kuna` is bound with `--kuna-bin` (forwarded to `w-kuna`), so no shell wrapper
/// is exec'd per decompile. T2 is lazy: there is no `--bg-t2`, so `kuna serve`
/// starts on the first decompile the agent asks for instead of warming pseudocode
/// for dozens of speculative functions (400+ MiB of RSS) right after open.
fn lysed_args(
    cfg: &StackConfig,
    state_dir: &Path,
    lysed_sock: &Path,
    trust_sock: &Path,
) -> Vec<OsString> {
    let mut a: Vec<OsString> = vec![
        "--state".into(),
        state_dir.into(),
        "--sock".into(),
        lysed_sock.into(),
        "--trust-sock".into(),
        trust_sock.into(),
        "--backend".into(),
        "local-guest".into(),
        "--allow-local-guest-for-test".into(),
        "--lyse-guest".into(),
        cfg.lyse_guest_bin.clone().into(),
        "--w-native".into(),
        cfg.w_native_bin.clone().into(),
    ];
    if let (Some(wk), Some(kb)) = (&cfg.w_kuna_bin, &cfg.kuna_bin) {
        a.extend(["--w-kuna".into(), wk.into(), "--kuna-bin".into(), kb.into()]);
    }
    if let Some(wd) = &cfg.w_dex_bin {
        a.extend(["--w-dex".into(), wd.into()]);
    }
    if let Some(wa) = &cfg.w_apple_bin {
        a.extend(["--w-apple".into(), wa.into()]);
    }
    if let Some(wg) = &cfg.w_ghidra_bin {
        a.extend(["--w-ghidra".into(), wg.into()]);
        for arg in &cfg.w_ghidra_args {
            a.extend(["--w-ghidra-arg".into(), arg.into()]);
        }
    }
    a.extend(["--workers", "1", "--max-live-vms", "1", "--disable-bg-t3"].map(OsString::from));
    if cfg.eager {
        a.push("--bg-t2".into());
    }
    a
}

/// Split `LYSE_W_GHIDRA_ARGS` on ASCII whitespace, dropping empty tokens. No shell
/// quoting: an argument that contains whitespace cannot be expressed.
fn split_w_ghidra_args(raw: Option<&str>) -> Vec<String> {
    raw.map(|s| s.split_ascii_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
}

/// True when `lyse open --help` names a `--preanalyze` flag.
fn lyse_open_offers_preanalyze(lyse: &Path) -> bool {
    run_capture_pg(
        Command::new(lyse).args(["open", "--help"]),
        None,
        Duration::from_secs(5),
        None,
    )
    .is_ok_and(|c| {
        String::from_utf8_lossy(&c.stdout).contains("--preanalyze")
            || c.stderr_lossy().contains("--preanalyze")
    })
}

/// Environment for `lyse-trustd` naming the verify toolchain: `LYSE_VERIFY_CLANG` and
/// `LYSE_VERIFY_LLD`. Unknown variables are ignored, so this is safe for every
/// `lyse-trustd` build.
fn trustd_toolchain_env(cfg: &StackConfig) -> Vec<(&'static str, PathBuf)> {
    let mut v = Vec::new();
    if let Some(c) = &cfg.verify_clang {
        v.push(("LYSE_VERIFY_CLANG", c.clone()));
    }
    if let Some(l) = &cfg.verify_lld {
        v.push(("LYSE_VERIFY_LLD", l.clone()));
    }
    v
}

/// `--clang <clang> --lld <ld.lld>` for `lyse-trustd`, each only when its `--help`
/// text advertises the flag: an older `lyse-trustd` rejects unknown flags, so it gets
/// the toolchain only through [`trustd_toolchain_env`].
fn trustd_toolchain_args(cfg: &StackConfig, help: &str) -> Vec<OsString> {
    let advertises = |flag: &str| {
        help.split(|c: char| c.is_whitespace() || matches!(c, '[' | ']' | '=' | ','))
            .any(|t| t == flag)
    };
    let mut a = Vec::new();
    for (flag, path) in [("--clang", &cfg.verify_clang), ("--lld", &cfg.verify_lld)] {
        if let Some(p) = path
            && advertises(flag)
        {
            a.push(flag.into());
            a.push(p.clone().into());
        }
    }
    a
}

/// `lyse-trustd --help` output (stdout and stderr), or empty when it cannot run.
fn trustd_help_text(trustd: &Path) -> String {
    run_capture_pg(
        Command::new(trustd).arg("--help"),
        None,
        Duration::from_secs(5),
        None,
    )
    .map(|c| {
        format!(
            "{}\n{}",
            String::from_utf8_lossy(&c.stdout),
            c.stderr_lossy()
        )
    })
    .unwrap_or_default()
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
        thread::sleep(Duration::from_millis(1));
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

    fn test_cfg(w_kuna: Option<&str>, kuna: Option<&str>) -> StackConfig {
        StackConfig {
            mode: TrustMode::Hermetic,
            state_dir: PathBuf::from("/tmp/le-x"),
            lyse_bin: PathBuf::from("/b/lyse"),
            lyse_shim_bin: None,
            lyse_trust_bin: PathBuf::from("/b/lyse-trust"),
            lyse_trustd_bin: PathBuf::from("/b/lyse-trustd"),
            lysed_bin: PathBuf::from("/b/lysed"),
            lyse_guest_bin: PathBuf::from("/b/lyse-guest"),
            w_native_bin: PathBuf::from("/b/w-native"),
            w_verify_bin: PathBuf::from("/b/w-verify"),
            w_kuna_bin: w_kuna.map(PathBuf::from),
            kuna_bin: kuna.map(PathBuf::from),
            w_dex_bin: None,
            w_apple_bin: None,
            w_ghidra_bin: None,
            w_ghidra_args: Vec::new(),
            lyse_jail_bin: None,
            sleigh_dir: PathBuf::from("/s"),
            verify_clang: Some(PathBuf::from("/t/clang")),
            verify_lld: Some(PathBuf::from("/t/ld.lld")),
            pinned_cpu: None,
            keep_state: false,
            eager: false,
        }
    }

    fn args_of(cfg: &StackConfig) -> Vec<String> {
        lysed_args(
            cfg,
            Path::new("/tmp/le-x"),
            Path::new("/tmp/le-x/run/lysed.sock"),
            Path::new("/tmp/le-x/run/trust.sock"),
        )
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
    }

    #[test]
    fn lysed_args_bind_kuna_directly_and_keep_t2_lazy() {
        let a = args_of(&test_cfg(Some("/b/w-kuna"), Some("/opt/it's/kuna")));
        let pos = |x: &str| a.iter().position(|y| y == x).unwrap();
        assert_eq!(a[pos("--w-kuna") + 1], "/b/w-kuna");
        assert_eq!(a[pos("--kuna-bin") + 1], "/opt/it's/kuna");
        assert_eq!(a[pos("--state") + 1], "/tmp/le-x");
        assert_eq!(a[pos("--sock") + 1], "/tmp/le-x/run/lysed.sock");
        // No eager background T2: `kuna serve` starts on the first decompile.
        assert!(!a.iter().any(|x| x.starts_with("--bg-t2")), "{a:?}");
        assert!(a.iter().any(|x| x == "--disable-bg-t3"));
        assert!(!a.iter().any(|x| x.ends_with(".sh")), "{a:?}");

        // Without a kuna binary, w-kuna is not configured at all.
        let a = args_of(&test_cfg(Some("/b/w-kuna"), None));
        assert!(!a.iter().any(|x| x == "--w-kuna" || x == "--kuna-bin"));
    }

    #[test]
    fn lysed_args_forward_mobile_container_workers_when_present() {
        let mut cfg = test_cfg(None, None);
        cfg.w_dex_bin = Some(PathBuf::from("/b/w-dex"));
        cfg.w_apple_bin = Some(PathBuf::from("/b/w-apple"));
        let a = args_of(&cfg);
        let pos = |x: &str| a.iter().position(|y| y == x).unwrap();
        assert_eq!(a[pos("--w-dex") + 1], "/b/w-dex");
        assert_eq!(a[pos("--w-apple") + 1], "/b/w-apple");
    }

    #[test]
    fn lysed_args_omit_optional_workers_when_absent() {
        let a = args_of(&test_cfg(None, None));
        for flag in ["--w-dex", "--w-apple", "--w-ghidra", "--w-ghidra-arg"] {
            assert!(!a.iter().any(|x| x == flag), "{flag} in {a:?}");
        }
        // Extra args without a w-ghidra binary are not forwarded either.
        let mut cfg = test_cfg(None, None);
        cfg.w_ghidra_args = vec!["--heap=2g".into()];
        let a = args_of(&cfg);
        assert!(!a.iter().any(|x| x == "--w-ghidra-arg"), "{a:?}");
    }

    #[test]
    fn lysed_args_forward_w_ghidra_but_keep_background_t3_off() {
        let mut cfg = test_cfg(None, None);
        cfg.w_ghidra_bin = Some(PathBuf::from("/b/w-ghidra"));
        cfg.w_ghidra_args = vec!["--heap=2g".into(), "--timeout=60".into()];
        let a = args_of(&cfg);
        let pos = |x: &str| a.iter().position(|y| y == x).unwrap();
        assert_eq!(a[pos("--w-ghidra") + 1], "/b/w-ghidra");
        let extra: Vec<&str> = a
            .windows(2)
            .filter(|w| w[0] == "--w-ghidra-arg")
            .map(|w| w[1].as_str())
            .collect();
        assert_eq!(extra, ["--heap=2g", "--timeout=60"]);
        assert!(a.iter().any(|x| x == "--disable-bg-t3"), "{a:?}");
        assert!(
            cfg.binary_inventory()
                .iter()
                .any(|(n, p)| *n == "w-ghidra" && p == Path::new("/b/w-ghidra"))
        );
        assert!(
            !test_cfg(None, None)
                .binary_inventory()
                .iter()
                .any(|(n, _)| *n == "w-ghidra")
        );
    }

    #[test]
    fn w_ghidra_args_split_on_whitespace_and_drop_empty_tokens() {
        assert!(split_w_ghidra_args(None).is_empty());
        assert!(split_w_ghidra_args(Some("  \t\n ")).is_empty());
        assert_eq!(
            split_w_ghidra_args(Some(" --heap=2g\t --timeout=60\n")),
            ["--heap=2g", "--timeout=60"]
        );
    }

    #[test]
    fn eager_stack_warms_t2_in_the_background() {
        let mut cfg = test_cfg(Some("/b/w-kuna"), Some("/b/kuna"));
        cfg.eager = true;
        let a = args_of(&cfg);
        assert_eq!(a.iter().filter(|x| *x == "--bg-t2").count(), 1, "{a:?}");
        assert!(a.iter().any(|x| x == "--disable-bg-t3"));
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
            let langs = store
                .join(name)
                .join("Ghidra/Processors/x86/data/languages");
            fs::create_dir_all(&langs).unwrap();
            fs::write(langs.join("x86.ldefs"), "<language_definitions/>").unwrap();
        }
        // Newest, but without the x86 language definitions.
        fs::create_dir_all(store.join("eeee-ghidra-sleigh-specs-13.0/Ghidra/Processors")).unwrap();
        assert_eq!(
            nix_store_sleigh_dir(store),
            Some(store.join("bbbb-ghidra-sleigh-specs-12.1.4/Ghidra/Processors"))
        );
        assert_eq!(nix_store_sleigh_dir(&store.join("missing")), None);
    }

    /// A 20-byte executable header of this host's native format.
    fn host_header() -> Vec<u8> {
        let mut h = vec![0u8; 20];
        if cfg!(target_os = "macos") {
            h[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        } else {
            h[..4].copy_from_slice(b"\x7fELF");
            let m: u16 = match std::env::consts::ARCH {
                "aarch64" => 183,
                "riscv64" => 243,
                _ => 62,
            };
            h[18..20].copy_from_slice(&m.to_le_bytes());
        }
        h
    }

    /// A 20-byte executable header this host cannot run: a Linux x86-64 ELF on
    /// macOS (the `/nix/store/*-lld-*` trap), a Mach-O on Linux.
    fn foreign_header() -> Vec<u8> {
        let mut h = vec![0u8; 20];
        if cfg!(target_os = "macos") {
            h[..4].copy_from_slice(b"\x7fELF");
            h[18] = 62;
        } else {
            h[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        }
        h
    }

    fn write_exe(p: &Path, body: &[u8]) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn host_executable_check_reads_the_magic_bytes() {
        let tmp = crate::util::TempDir::new("host-magic").unwrap();
        let native = tmp.path().join("native");
        let foreign = tmp.path().join("foreign");
        let script = tmp.path().join("script");
        write_exe(&native, &host_header());
        write_exe(&foreign, &foreign_header());
        write_exe(&script, b"#!/bin/sh\nexec true\n");
        assert!(is_host_executable(&native));
        assert!(!is_host_executable(&foreign));
        assert!(!is_host_executable(&script));
        assert!(runs_on_host(&script));
        assert!(!runs_on_host(&foreign));
        fs::set_permissions(&native, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_host_executable(&native));
    }

    #[test]
    fn nix_store_lld_picks_newest_host_binary_and_skips_foreign_ones() {
        let tmp = crate::util::TempDir::new("lld-discovery").unwrap();
        let store = tmp.path();
        let mk = |name: &str, body: Option<Vec<u8>>| {
            let d = store.join(name).join("bin");
            fs::create_dir_all(&d).unwrap();
            if let Some(b) = body {
                write_exe(&d.join("ld.lld"), &b);
            }
        };
        mk("aaaa-lld-9.0.1", Some(host_header()));
        mk("bbbb-lld-21.1.8", Some(host_header()));
        mk("cccc-lld-22.1.8-lib", None);
        mk("dddd-lld-30.0.0.drv", Some(host_header()));
        mk("eeee-lldb-40.0", Some(host_header()));
        // Newest, but built for another OS: never picked.
        mk("ffff-lld-25.0.0", Some(foreign_header()));
        mk("gggg-lld-26.0.0", Some(b"".to_vec()));
        assert_eq!(
            nix_store_lld(store),
            Some(store.join("bbbb-lld-21.1.8/bin/ld.lld"))
        );
        assert_eq!(nix_store_lld(&store.join("missing")), None);
    }

    #[test]
    fn nix_store_scans_find_verify_toolchain_and_unwrapped_clangs() {
        let tmp = crate::util::TempDir::new("clang-discovery").unwrap();
        let store = tmp.path();
        let exe = |rel: &str, body: Vec<u8>| write_exe(&store.join(rel), &body);
        exe("aaaa-clang-21.1.8/bin/clang", host_header());
        exe("bbbb-clang-22.1.8/bin/clang", host_header());
        exe("cccc-clang-23.0.0/bin/clang", foreign_header());
        exe(
            "dddd-clang-24.0.0/bin/clang",
            b"#!/bin/sh\nexec x\n".to_vec(),
        );
        exe("eeee-clang-25.0.0-lib/bin/clang", host_header());
        exe("ffff-clang-wrapper-26.0.0/bin/clang", host_header());
        exe("gggg-lyse-verify-toolchain/bin/clang", host_header());
        exe("gggg-lyse-verify-toolchain/bin/ld.lld", host_header());
        exe("hhhh-verify-toolchain-2/bin/clang", foreign_header());
        exe("iiii-verify-toolchain.drv/bin/clang", host_header());
        assert_eq!(
            nix_store_clangs(store),
            vec![
                store.join("bbbb-clang-22.1.8/bin/clang"),
                store.join("aaaa-clang-21.1.8/bin/clang"),
            ]
        );
        assert_eq!(
            nix_store_verify_toolchain_bins(store, "clang"),
            vec![store.join("gggg-lyse-verify-toolchain/bin/clang")]
        );
        assert_eq!(
            nix_store_verify_toolchain_bins(store, "ld.lld"),
            vec![store.join("gggg-lyse-verify-toolchain/bin/ld.lld")]
        );
        assert!(nix_store_clangs(&store.join("missing")).is_empty());
    }

    #[test]
    fn verify_clang_probe_rejects_a_non_compiler_and_an_explicit_override_never_falls_back() {
        let tmp = crate::util::TempDir::new("clang-probe-test").unwrap();
        let fake = tmp.path().join("clang");
        write_exe(&fake, b"#!/bin/sh\nexit 0\n");
        // Exits 0 but writes no object.
        assert!(probe_verify_clang(&fake).is_err());
        let e = discover_verify_clang_in(Some(&fake), tmp.path()).unwrap_err();
        assert!(e.starts_with("--verify-clang"), "{e}");
        assert!(probe_verify_clang(&tmp.path().join("missing")).is_err());
    }

    /// The probe accepts a real compiler when one is available (`nix develop` puts the
    /// LLVM toolchain on `PATH`; macOS also has `/usr/bin/clang`).
    #[test]
    fn verify_clang_discovery_finds_a_working_compiler_when_one_exists() {
        if env::var_os("LYSE_VERIFY_CLANG").is_some() {
            return;
        }
        match discover_verify_clang(None) {
            Ok(c) => {
                probe_verify_clang(&c.path).unwrap();
                assert!(c.path.is_absolute(), "{}", c.path.display());
            }
            Err(e) => assert!(which("clang").is_none(), "clang on PATH but: {e}"),
        }
    }

    #[test]
    fn trustd_gets_the_toolchain_by_env_and_by_flag_only_when_advertised() {
        let cfg = test_cfg(None, None);
        let env: Vec<(&str, String)> = trustd_toolchain_env(&cfg)
            .into_iter()
            .map(|(k, v)| (k, v.display().to_string()))
            .collect();
        assert_eq!(
            env,
            vec![
                ("LYSE_VERIFY_CLANG", "/t/clang".to_string()),
                ("LYSE_VERIFY_LLD", "/t/ld.lld".to_string())
            ]
        );
        let old_help = "Test-only: --zone2b local-process --w-verify PATH --sleigh-dir DIR";
        assert!(trustd_toolchain_args(&cfg, old_help).is_empty());
        let new_help = "--w-verify PATH --sleigh-dir DIR [--clang PATH] [--lld PATH]";
        let a: Vec<String> = trustd_toolchain_args(&cfg, new_help)
            .into_iter()
            .map(|x| x.to_string_lossy().into_owned())
            .collect();
        assert_eq!(a, ["--clang", "/t/clang", "--lld", "/t/ld.lld"]);
        // `--clang-foo` is not `--clang`.
        assert!(trustd_toolchain_args(&cfg, "[--clang-foo PATH]").is_empty());
    }

    #[test]
    fn sibling_lld_follows_a_wrapper_script_to_the_unwrapped_compiler() {
        let tmp = crate::util::TempDir::new("lld-sibling").unwrap();
        let wrap = tmp.path().join("wrapper/bin");
        let real = tmp.path().join("clang-21/bin");
        fs::create_dir_all(&wrap).unwrap();
        fs::create_dir_all(&real).unwrap();
        write_exe(&real.join("clang"), &host_header());
        write_exe(
            &wrap.join("clang"),
            format!(
                "#!/bin/sh\nexec \"{}\" \"$@\"\n",
                real.join("clang").display()
            )
            .as_bytes(),
        );
        assert_eq!(sibling_lld(&wrap.join("clang")), None);
        // A foreign-format linker beside the compiler is skipped.
        write_exe(&real.join("ld.lld"), &foreign_header());
        assert_eq!(sibling_lld(&wrap.join("clang")), None);
        write_exe(&real.join("ld.lld"), &host_header());
        assert_eq!(sibling_lld(&wrap.join("clang")), Some(real.join("ld.lld")));
        write_exe(&wrap.join("ld.lld"), &host_header());
        assert_eq!(sibling_lld(&wrap.join("clang")), Some(wrap.join("ld.lld")));
        // An explicit path always wins, as given.
        assert_eq!(
            discover_lld(Some(Path::new("/x/ld.lld")), &wrap.join("clang")),
            Some(PathBuf::from("/x/ld.lld"))
        );
    }

    /// Run the stack's `lyse` CLI the way the `lyse` arm does (env from [`LyseStack::env_vars`]).
    fn lyse(st: &LyseStack, ws: &str, args: &[&str]) -> (bool, String, String) {
        let mut cmd = Command::new(&st.cfg.lyse_bin);
        cmd.args(args);
        for (k, v) in st.env_vars(Some(ws)) {
            cmd.env(k, v);
        }
        let cap = run_capture_pg(&mut cmd, None, Duration::from_secs(180), None).unwrap();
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
        let clang = discover_verify_clang(None).ok().map(|c| c.path);
        let lld = clang.as_deref().and_then(|c| discover_lld(None, c));
        let cfg = StackConfig::discover(
            requested.path().join("lyse-state"),
            TrustMode::Hermetic,
            None,
            None,
            None,
            clang,
            lld,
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
            None,
        )
        .unwrap();
        assert!(cap.timed_out);
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "hung waiting on leaked pipe: {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn run_capture_pg_reports_spawn_and_reaps_a_leaked_pipe_holder_after_normal_exit() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let seen = AtomicU32::new(0);
        let record = |pid: u32| seen.store(pid, Ordering::SeqCst);
        // The shell exits 0 at once while a background sleeper keeps stdout open.
        let t0 = Instant::now();
        let cap = run_capture_pg(
            Command::new("/bin/sh").args(["-c", "echo hi; (sleep 30) & exit 0"]),
            None,
            Duration::from_secs(20),
            Some(&record),
        )
        .unwrap();
        assert!(!cap.timed_out);
        assert!(cap.ok());
        assert_eq!(String::from_utf8_lossy(&cap.stdout), "hi\n");
        assert_ne!(seen.load(Ordering::SeqCst), 0);
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "hung on a leaked pipe: {:?}",
            t0.elapsed()
        );

        // A clean exit returns without waiting for the grace period.
        let t0 = Instant::now();
        let cap = run_capture_pg(
            Command::new("/bin/sh").args(["-c", "cat; echo done >&2"]),
            Some(b"in"),
            Duration::from_secs(20),
            None,
        )
        .unwrap();
        assert_eq!(cap.stdout, b"in");
        assert_eq!(cap.stderr, b"done\n");
        assert!(t0.elapsed() < PIPE_GRACE * 5, "{:?}", t0.elapsed());
    }
}
