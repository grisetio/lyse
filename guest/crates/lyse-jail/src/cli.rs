//! Command-line parsing for the `lyse-jail` binary. Platform-independent and
//! free of external dependencies.

use crate::arch::Arch;
use crate::config::{FsRules, LandlockMode, Limits, RunConfig};
use crate::profile::{Mode, Profile, Violation};
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

/// Usage text printed by `--help` and on usage errors.
pub const USAGE: &str = "\
usage:
  lyse-jail --profile strict-rust|jvm-decompiler [options] -- <cmd> [args...]
  lyse-jail --self-test strict-rust|jvm-decompiler
  lyse-jail --dump-filter strict-rust|jvm-decompiler [--arch aarch64|x86_64] [--mode launcher|in-process]

options:
  --namespaces           new user, PID, mount, IPC, and network namespaces
                         (process-jailed-degraded tier)
  --ro <path>            Landlock read-only path (repeatable)
  --rw <path>            Landlock read-write path, never executable (repeatable)
  --exec <path>          Landlock executable path (repeatable; jvm-decompiler only,
                         strict-rust may execute only <cmd>)
  --mem-mb <n>           RLIMIT_AS in MiB (default: 4096 strict-rust, 16384 jvm-decompiler)
  --cpu-s <n>            RLIMIT_CPU in seconds (default: unlimited)
  --nofile <n>           RLIMIT_NOFILE (default: 1024 strict-rust, 4096 jvm-decompiler)
  --fsize-mb <n>         RLIMIT_FSIZE in MiB (default: 1024)
  --uid <n> / --gid <n>  drop to this UID/GID before sealing (root only)
  --kill-on-violation    kill the process on critical syscalls instead of EPERM
  --require-landlock     fail if the kernel cannot enforce Landlock
  --verbose              print what was enforced to stderr
  --help, --version

exit status: the program's own status, 128+N if it died from signal N,
125 for a jail setup failure, 126 if <cmd> cannot be executed, 127 if it
does not exist. --self-test exits 0 iff every probe passes.
";

/// A parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Run a program in the jail.
    Run(Box<RunConfig>),
    /// Exercise the profile's denied syscalls in a jailed child.
    SelfTest(Profile),
    /// Internal: run probes as an already-jailed target (used by
    /// `--self-test` to check the launcher path end to end).
    SelfTestProbe(Profile),
    /// Internal: running under the exec gate only (used by `--self-test`).
    SelfTestGate,
    /// Print the compiled filter.
    DumpFilter {
        /// Profile.
        profile: Profile,
        /// Architecture.
        arch: Arch,
        /// Install mode.
        mode: Mode,
    },
    /// Print usage.
    Help,
    /// Print the version.
    Version,
}

/// A usage error with a message for stderr.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageError(pub String);

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

fn err<T>(msg: impl Into<String>) -> Result<T, UsageError> {
    Err(UsageError(msg.into()))
}

fn utf8<'a>(flag: &str, v: &'a OsStr) -> Result<&'a str, UsageError> {
    v.to_str()
        .ok_or_else(|| UsageError(format!("{flag}: value is not valid UTF-8")))
}

fn number(flag: &str, v: &OsStr) -> Result<u64, UsageError> {
    let s = utf8(flag, v)?;
    match s.parse::<u64>() {
        Ok(0) => err(format!("{flag}: must be greater than zero")),
        Ok(n) => Ok(n),
        Err(_) => err(format!("{flag}: `{s}` is not a positive integer")),
    }
}

fn id(flag: &str, v: &OsStr) -> Result<u32, UsageError> {
    let s = utf8(flag, v)?;
    s.parse::<u32>()
        .map_err(|_| UsageError(format!("{flag}: `{s}` is not a valid id")))
}

fn path(flag: &str, v: &OsStr) -> Result<PathBuf, UsageError> {
    if v.is_empty() {
        return err(format!("{flag}: empty path"));
    }
    Ok(PathBuf::from(v))
}

/// Parse the arguments after `argv[0]`.
pub fn parse<I>(args: I) -> Result<Command, UsageError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut it = args.into_iter();
    let mut profile: Option<Profile> = None;
    let mut self_test: Option<Profile> = None;
    let mut probe: Option<Profile> = None;
    let mut dump: Option<Profile> = None;
    let mut arch: Option<Arch> = None;
    let mut mode: Option<Mode> = None;
    let mut namespaces = false;
    let mut fs = FsRules::default();
    let mut mem_mb = None;
    let mut cpu_s = None;
    let mut nofile = None;
    let mut fsize_mb = None;
    let mut uid = None;
    let mut gid = None;
    let mut violation = Violation::Errno;
    let mut landlock = LandlockMode::BestEffort;
    let mut verbose = false;
    let mut command: Option<Vec<OsString>> = None;

    while let Some(arg) = it.next() {
        let Some(flag) = arg.to_str() else {
            return err(format!(
                "unexpected argument {arg:?}; put the program after `--`"
            ));
        };
        let mut value = |name: &str| -> Result<OsString, UsageError> {
            it.next()
                .ok_or_else(|| UsageError(format!("{name} needs a value")))
        };
        match flag {
            "--" => {
                command = Some(it.by_ref().collect());
                break;
            }
            "--help" | "-h" => return Ok(Command::Help),
            "--self-test-gate" => return Ok(Command::SelfTestGate),
            "--version" | "-V" => return Ok(Command::Version),
            "--profile" => {
                let v = value(flag)?;
                set_once(
                    &mut profile,
                    flag,
                    utf8(flag, &v)?.parse().map_err(UsageError)?,
                )?;
            }
            "--self-test" => {
                let v = value(flag)?;
                set_once(
                    &mut self_test,
                    flag,
                    utf8(flag, &v)?.parse().map_err(UsageError)?,
                )?;
            }
            "--self-test-probe" => {
                let v = value(flag)?;
                set_once(
                    &mut probe,
                    flag,
                    utf8(flag, &v)?.parse().map_err(UsageError)?,
                )?;
            }
            "--dump-filter" => {
                let v = value(flag)?;
                set_once(
                    &mut dump,
                    flag,
                    utf8(flag, &v)?.parse().map_err(UsageError)?,
                )?;
            }
            "--arch" => {
                let v = value(flag)?;
                set_once(
                    &mut arch,
                    flag,
                    utf8(flag, &v)?.parse().map_err(UsageError)?,
                )?;
            }
            "--mode" => {
                let v = value(flag)?;
                let m = match utf8(flag, &v)? {
                    "launcher" => Mode::Launcher,
                    "in-process" => Mode::InProcess,
                    other => {
                        return err(format!(
                            "--mode: unknown mode `{other}` (expected launcher or in-process)"
                        ));
                    }
                };
                set_once(&mut mode, flag, m)?;
            }
            "--namespaces" => namespaces = true,
            "--ro" => fs.ro.push(path(flag, &value(flag)?)?),
            "--rw" => fs.rw.push(path(flag, &value(flag)?)?),
            "--exec" => fs.exec.push(path(flag, &value(flag)?)?),
            "--mem-mb" => set_once(&mut mem_mb, flag, number(flag, &value(flag)?)?)?,
            "--cpu-s" => set_once(&mut cpu_s, flag, number(flag, &value(flag)?)?)?,
            "--nofile" => set_once(&mut nofile, flag, number(flag, &value(flag)?)?)?,
            "--fsize-mb" => set_once(&mut fsize_mb, flag, number(flag, &value(flag)?)?)?,
            "--uid" => set_once(&mut uid, flag, id(flag, &value(flag)?)?)?,
            "--gid" => set_once(&mut gid, flag, id(flag, &value(flag)?)?)?,
            "--kill-on-violation" => violation = Violation::KillProcess,
            "--require-landlock" => landlock = LandlockMode::Required,
            "--verbose" | "-v" => verbose = true,
            other if other.starts_with('-') => return err(format!("unknown option `{other}`")),
            other => {
                return err(format!(
                    "unexpected argument `{other}`; put the program after `--`"
                ));
            }
        }
    }

    let modes = [
        profile.is_some(),
        self_test.is_some(),
        probe.is_some(),
        dump.is_some(),
    ];
    if modes.iter().filter(|&&m| m).count() > 1 {
        return err("use only one of --profile, --self-test, and --dump-filter");
    }
    let run_only = namespaces
        || !fs.ro.is_empty()
        || !fs.rw.is_empty()
        || !fs.exec.is_empty()
        || mem_mb.is_some()
        || cpu_s.is_some()
        || nofile.is_some()
        || fsize_mb.is_some()
        || uid.is_some()
        || gid.is_some()
        || violation != Violation::Errno
        || landlock != LandlockMode::BestEffort;

    if let Some(p) = dump {
        if run_only || command.is_some() {
            return err("--dump-filter takes only --arch and --mode");
        }
        let arch = match arch.or_else(Arch::native) {
            Some(a) => a,
            None => {
                return err("--dump-filter: this build has no native architecture; pass --arch");
            }
        };
        return Ok(Command::DumpFilter {
            profile: p,
            arch,
            mode: mode.unwrap_or(Mode::Launcher),
        });
    }
    if arch.is_some() || mode.is_some() {
        return err("--arch and --mode apply only to --dump-filter");
    }
    if let Some(p) = self_test.or(probe) {
        if run_only || command.is_some() {
            return err("--self-test takes no other options");
        }
        return Ok(if self_test.is_some() {
            Command::SelfTest(p)
        } else {
            Command::SelfTestProbe(p)
        });
    }
    let Some(profile) = profile else {
        return err("missing --profile (or --self-test / --dump-filter)");
    };
    let Some(mut command) = command else {
        return err("missing `-- <cmd> [args...]`");
    };
    if command.is_empty() {
        return err("missing <cmd> after `--`");
    }
    if command[0].is_empty() {
        return err("<cmd> is empty");
    }
    if profile == Profile::StrictRust && !fs.exec.is_empty() {
        return err("--exec is not allowed with strict-rust: only <cmd> itself may be executed");
    }
    if uid.is_none() && gid.is_some() {
        return err("--gid needs --uid");
    }
    let defaults = Limits::for_profile(profile);
    let limits = Limits {
        mem_mb: mem_mb.or(defaults.mem_mb),
        cpu_s: cpu_s.or(defaults.cpu_s),
        nofile: nofile.or(defaults.nofile),
        fsize_mb: fsize_mb.or(defaults.fsize_mb),
    };
    let program = command.remove(0);
    Ok(Command::Run(Box::new(RunConfig {
        profile,
        namespaces,
        fs,
        limits,
        uid,
        gid: gid.or(uid),
        violation,
        landlock,
        verbose,
        program,
        args: command,
    })))
}

fn set_once<T>(slot: &mut Option<T>, flag: &str, v: T) -> Result<(), UsageError> {
    if slot.is_some() {
        return err(format!("{flag} given more than once"));
    }
    *slot = Some(v);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Command, UsageError> {
        parse(args.iter().map(OsString::from))
    }

    #[test]
    fn full_run_command() {
        let c = p(&[
            "--profile",
            "jvm-decompiler",
            "--namespaces",
            "--ro",
            "/",
            "--ro",
            "/sample",
            "--rw",
            "/scratch",
            "--exec",
            "/jdk",
            "--exec",
            "/ghidra/decompile",
            "--mem-mb",
            "8192",
            "--cpu-s",
            "600",
            "--nofile",
            "2048",
            "--fsize-mb",
            "512",
            "--uid",
            "1000",
            "--kill-on-violation",
            "--require-landlock",
            "--verbose",
            "--",
            "/jdk/bin/java",
            "-jar",
            "--profile",
        ])
        .unwrap();
        let Command::Run(r) = c else { panic!("{c:?}") };
        assert_eq!(r.profile, Profile::JvmDecompiler);
        assert!(r.namespaces && r.verbose);
        assert_eq!(r.fs.ro, vec![PathBuf::from("/"), PathBuf::from("/sample")]);
        assert_eq!(r.fs.rw, vec![PathBuf::from("/scratch")]);
        assert_eq!(r.fs.exec.len(), 2);
        assert_eq!(
            r.limits,
            Limits {
                mem_mb: Some(8192),
                cpu_s: Some(600),
                nofile: Some(2048),
                fsize_mb: Some(512)
            }
        );
        assert_eq!((r.uid, r.gid), (Some(1000), Some(1000)));
        assert_eq!(r.violation, Violation::KillProcess);
        assert_eq!(r.landlock, LandlockMode::Required);
        assert_eq!(r.program, OsString::from("/jdk/bin/java"));
        // Everything after `--` belongs to the program, even flag-like words.
        assert_eq!(
            r.args,
            vec![OsString::from("-jar"), OsString::from("--profile")]
        );
    }

    #[test]
    fn defaults_per_profile() {
        let Command::Run(r) = p(&["--profile", "strict-rust", "--", "/bin/w-native"]).unwrap()
        else {
            panic!()
        };
        assert_eq!(r.limits, Limits::for_profile(Profile::StrictRust));
        assert_eq!(r.limits.mem_mb, Some(4096));
        assert_eq!(r.limits.cpu_s, None);
        assert!(!r.namespaces);
        assert_eq!(r.violation, Violation::Errno);
        assert_eq!(r.landlock, LandlockMode::BestEffort);
        let Command::Run(r) = p(&["--profile", "jvm-decompiler", "--", "java"]).unwrap() else {
            panic!()
        };
        assert_eq!(r.limits.mem_mb, Some(16384));
    }

    #[test]
    fn strict_rust_rejects_exec_paths() {
        let e = p(&["--profile", "strict-rust", "--exec", "/bin", "--", "/bin/x"]).unwrap_err();
        assert!(e.0.contains("--exec is not allowed"), "{e}");
    }

    #[test]
    fn self_test_and_dump() {
        assert_eq!(
            p(&["--self-test", "strict-rust"]).unwrap(),
            Command::SelfTest(Profile::StrictRust)
        );
        assert_eq!(
            p(&["--self-test-probe", "jvm-decompiler"]).unwrap(),
            Command::SelfTestProbe(Profile::JvmDecompiler)
        );
        assert_eq!(p(&["--self-test-gate"]).unwrap(), Command::SelfTestGate);
        // The sentinel used by exec-escape probes must be a usage error.
        assert!(p(&["--exec-escape-sentinel"]).is_err());
        assert!(p(&["--self-test", "strict-rust", "--ro", "/"]).is_err());
        assert!(p(&["--self-test", "strict-rust", "--", "x"]).is_err());
        assert_eq!(
            p(&[
                "--dump-filter",
                "jvm-decompiler",
                "--arch",
                "x86_64",
                "--mode",
                "in-process"
            ])
            .unwrap(),
            Command::DumpFilter {
                profile: Profile::JvmDecompiler,
                arch: Arch::X86_64,
                mode: Mode::InProcess
            }
        );
        assert!(p(&["--profile", "strict-rust", "--arch", "x86_64", "--", "x"]).is_err());
    }

    #[test]
    fn usage_errors() {
        let cases: &[&[&str]] = &[
            &[],
            &["--profile", "strict-rust"],
            &["--profile", "strict-rust", "--"],
            &["--profile", "strict-rust", "--", ""],
            &["--profile", "bwrap", "--", "x"],
            &["--profile"],
            &["--profile", "strict-rust", "--mem-mb", "0", "--", "x"],
            &["--profile", "strict-rust", "--mem-mb", "-5", "--", "x"],
            &["--profile", "strict-rust", "--cpu-s", "ten", "--", "x"],
            &[
                "--profile",
                "strict-rust",
                "--mem-mb",
                "1",
                "--mem-mb",
                "2",
                "--",
                "x",
            ],
            &["--profile", "strict-rust", "--bogus", "--", "x"],
            &["--profile", "strict-rust", "stray", "--", "x"],
            &["--profile", "strict-rust", "--gid", "5", "--", "x"],
            &["--profile", "strict-rust", "--ro", "", "--", "x"],
            &["--profile", "strict-rust", "--self-test", "strict-rust"],
            &["--uid", "1", "--", "x"],
        ];
        for c in cases {
            assert!(p(c).is_err(), "{c:?} should fail");
        }
    }

    #[test]
    fn help_and_version() {
        assert_eq!(p(&["--help"]).unwrap(), Command::Help);
        assert_eq!(p(&["--version"]).unwrap(), Command::Version);
        assert!(USAGE.contains("--self-test"));
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_program_arguments_pass_through() {
        use std::os::unix::ffi::OsStringExt;
        let raw = OsString::from_vec(vec![0x2f, 0xff, 0xfe]);
        let args = vec![
            OsString::from("--profile"),
            OsString::from("strict-rust"),
            OsString::from("--"),
            raw.clone(),
            raw.clone(),
        ];
        let Command::Run(r) = parse(args).unwrap() else {
            panic!()
        };
        assert_eq!(r.program, raw);
        assert_eq!(r.args, vec![raw]);
    }
}
