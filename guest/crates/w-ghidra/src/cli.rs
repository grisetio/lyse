//! Command-line parsing for the `w-ghidra` binary. Usage errors are fixed
//! strings and never echo argument values.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use lyse_proto::hash::hex_decode_lower_fixed;
use lyse_proto::id::SliceSha256;

use crate::json::parse_hex_u64;
use crate::launch::{JailConfig, LaunchConfig};
use crate::rpc::Limits;

pub const USAGE: &str = "\
usage:
  w-ghidra --sample <path> --headless <analyzeHeadless> --script-dir <dir> [options]
  w-ghidra --sample <path> --headless <java> --headless-arg @<ghidra>/support/headless.args
           --script-dir <dir> [options]

Speaks lyse_proto::wire WorkerRequest/WorkerResponse frames on stdin/stdout.
Serves WorkerRequest::DecompileT3 from one persistent headless Ghidra session.

options:
  --headless-arg <arg>        argument placed before the analyzeHeadless
                              arguments (repeatable)
  --ghidra-home <dir>         Ghidra install root (jail: read and exec)
  --java-home <dir>           JDK root (exported as JAVA_HOME; jail: read and exec)
  --scratch <dir>             tmpfs root for the scratch project (default /tmp)
  --slice-sha256 <hex>        slice served (default: SHA-256 of the sample)
  --link-base <0xhex>         image base lyse uses for this slice
  --timeout-s <n>             per-function decompiler timeout (default 30)
  --grace-s <n>               wall-clock grace before kill (default 15)
  --startup-timeout-s <n>     import and analysis budget (default 1800)
  --analysis-timeout-s <n>    headless -analysisTimeoutPerFile
  --max-cpu <n>               headless -max-cpu
  --jail <path>               wrap the child in lyse-jail --profile jvm-decompiler
  --jail-arg <arg>            extra lyse-jail argument (repeatable)
  --path <PATH>               PATH for the child (default /usr/bin:/bin)
  --help
";

/// Parsed configuration.
#[derive(Debug, Clone)]
pub struct Cli {
    pub launch: LaunchConfig,
    pub slice: Option<SliceSha256>,
    pub link_base: Option<u64>,
    pub timeout_s: u32,
    pub limits: Limits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliError {
    Help,
    UnknownFlag,
    MissingValue,
    BadValue,
    MissingRequired,
}

impl CliError {
    pub fn message(self) -> &'static str {
        match self {
            Self::Help => "",
            Self::UnknownFlag => "w-ghidra: unknown flag",
            Self::MissingValue => "w-ghidra: flag needs a value",
            Self::BadValue => "w-ghidra: invalid flag value",
            Self::MissingRequired => "w-ghidra: --sample, --headless and --script-dir are required",
        }
    }
}

fn num<T: std::str::FromStr>(v: &OsString) -> Result<T, CliError> {
    v.to_str()
        .and_then(|s| s.parse::<T>().ok())
        .ok_or(CliError::BadValue)
}

/// Parse arguments, excluding the program name.
pub fn parse<I: IntoIterator<Item = OsString>>(args: I) -> Result<Cli, CliError> {
    let mut it = args.into_iter();
    let mut sample = None;
    let mut headless = None;
    let mut headless_prefix = Vec::new();
    let mut script_dir = None;
    let mut ghidra_home = None;
    let mut java_home = None;
    let mut scratch_root = PathBuf::from("/tmp");
    let mut slice = None;
    let mut link_base = None;
    let mut timeout_s = 30u32;
    let mut limits = Limits::default();
    let mut analysis_timeout_s = None;
    let mut max_cpu = None;
    let mut jail_prog: Option<PathBuf> = None;
    let mut jail_args = Vec::new();
    let mut path_env = None;

    while let Some(flag) = it.next() {
        let flag = flag.to_str().ok_or(CliError::UnknownFlag)?.to_owned();
        if flag == "--help" || flag == "-h" {
            return Err(CliError::Help);
        }
        let v = it.next().ok_or(CliError::MissingValue)?;
        match flag.as_str() {
            "--sample" => sample = Some(PathBuf::from(v)),
            "--headless" => headless = Some(PathBuf::from(v)),
            "--headless-arg" => headless_prefix.push(v),
            "--script-dir" => script_dir = Some(PathBuf::from(v)),
            "--ghidra-home" => ghidra_home = Some(PathBuf::from(v)),
            "--java-home" => java_home = Some(PathBuf::from(v)),
            "--scratch" => scratch_root = PathBuf::from(v),
            "--slice-sha256" => {
                let s = v.to_str().ok_or(CliError::BadValue)?;
                let b = hex_decode_lower_fixed::<32>(s).ok_or(CliError::BadValue)?;
                slice = Some(SliceSha256::from_bytes(b));
            }
            "--link-base" => {
                link_base = Some(
                    v.to_str()
                        .and_then(parse_hex_u64)
                        .ok_or(CliError::BadValue)?,
                );
            }
            "--timeout-s" => {
                timeout_s = num::<u32>(&v)?;
                if !(1..=3600).contains(&timeout_s) {
                    return Err(CliError::BadValue);
                }
            }
            "--grace-s" => limits.call_grace = Duration::from_secs(num(&v)?),
            "--startup-timeout-s" => limits.startup_timeout = Duration::from_secs(num(&v)?),
            "--analysis-timeout-s" => analysis_timeout_s = Some(num(&v)?),
            "--max-cpu" => max_cpu = Some(num(&v)?),
            "--jail" => jail_prog = Some(PathBuf::from(v)),
            "--jail-arg" => jail_args.push(v),
            "--path" => path_env = Some(v),
            _ => return Err(CliError::UnknownFlag),
        }
    }

    let (Some(sample), Some(headless), Some(script_dir)) = (sample, headless, script_dir) else {
        return Err(CliError::MissingRequired);
    };
    let jail = jail_prog.map(|program| JailConfig {
        program,
        extra_args: jail_args,
    });
    Ok(Cli {
        launch: LaunchConfig {
            sample,
            headless,
            headless_prefix,
            ghidra_home,
            script_dir,
            scratch_root,
            java_home,
            max_cpu,
            analysis_timeout_s,
            jail,
            path_env,
        },
        slice,
        link_base,
        timeout_s,
        limits,
    })
}
