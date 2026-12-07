#![forbid(unsafe_code)]

//! `w-apple` binary.
//!
//! `analyze` and `ipsw` write one closed JSON report to stdout. Wire mode
//! (`--wire --sample <path>`) reads one `WorkerRequest` frame from stdin and
//! writes one `WorkerResponse` frame to stdout. Stderr carries only fixed
//! usage text and typed error codes; it never echoes an argument, a path, or
//! target bytes (INV-RED-5).

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use lyse_proto::wire::{
    ErrorCode, TypedError, WireCodec, WorkerRequest, WorkerResponse, read_frame,
};
use w_apple::out::JsonOut;
use w_apple::{analyze, ipa, ipsw, read_target};

/// Cap on one request frame; worker requests are small fixed records.
const MAX_REQUEST_LEN: usize = 64 * 1024;

const USAGE: &str = "\
usage: w-apple analyze <file>
       w-apple ipsw [--bin <path>] [--timeout-ms <ms>] [--max-output <bytes>] <file>
       w-apple --wire --sample <path>
       w-apple --help | --version

analyze and ipsw write one closed JSON report to stdout: enum names,
numbers, SHA-256 digests, and canonical str@/sym@ handles only.

--wire (or wire) reads one WorkerRequest frame from stdin about the .ipa
sample at <path> and writes one WorkerResponse frame to stdout.
";

enum Cmd {
    Analyze(PathBuf),
    Ipsw(ipsw::Config, PathBuf),
    Wire(PathBuf),
    Help,
    Version,
}

fn num<T: std::str::FromStr>(v: Option<OsString>, msg: &'static str) -> Result<T, &'static str> {
    v.and_then(|v| v.to_str()?.parse().ok()).ok_or(msg)
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Cmd, &'static str> {
    let mut it = args.into_iter();
    let verb = it.next().ok_or("missing command")?;
    let mut file = None;
    match verb.to_str() {
        Some("--help" | "-h") => Ok(Cmd::Help),
        Some("--version" | "-V") => Ok(Cmd::Version),
        Some("analyze") => {
            for a in it.by_ref() {
                match a.to_str() {
                    Some(s) if s.starts_with("--") => return Err("unknown option"),
                    _ if file.is_none() => file = Some(PathBuf::from(a)),
                    _ => return Err("too many arguments"),
                }
            }
            Ok(Cmd::Analyze(file.ok_or("missing file")?))
        }
        Some("ipsw") => {
            let mut cfg = ipsw::Config::default();
            while let Some(a) = it.next() {
                match a.to_str() {
                    Some("--bin") => cfg.bin = it.next().ok_or("--bin needs a path")?.into(),
                    Some("--timeout-ms") => {
                        let ms: u64 = num(it.next(), "--timeout-ms needs a number")?;
                        cfg.timeout = Duration::from_millis(ms.max(1));
                    }
                    Some("--max-output") => {
                        cfg.max_output = num(it.next(), "--max-output needs a number")?
                    }
                    Some(s) if s.starts_with("--") => return Err("unknown option"),
                    _ if file.is_none() => file = Some(PathBuf::from(a)),
                    _ => return Err("too many arguments"),
                }
            }
            Ok(Cmd::Ipsw(cfg, file.ok_or("missing file")?))
        }
        Some("--wire" | "wire") => {
            let mut sample = None;
            while let Some(a) = it.next() {
                match a.to_str() {
                    Some("--sample") if sample.is_none() => {
                        sample = Some(PathBuf::from(it.next().ok_or("--sample needs a path")?));
                    }
                    Some("--sample") => return Err("--sample given twice"),
                    Some(s) if s.starts_with("--") => return Err("unknown option"),
                    _ => return Err("too many arguments"),
                }
            }
            Ok(Cmd::Wire(sample.ok_or("missing --sample")?))
        }
        _ => Err("unknown command"),
    }
}

/// Answer one request frame from `input` about the sample at `sample` with
/// one response frame on `output`. Every failure about the request or the
/// sample becomes a typed `WorkerResponse::Error`.
fn wire<R: Read, W: Write>(sample: &Path, mut input: R, mut output: W) -> io::Result<()> {
    let resp = match read_frame::<_, WorkerRequest>(&mut input, MAX_REQUEST_LEN) {
        Err(_) => WorkerResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 0)),
        Ok(req) if ipa::serves(&req) => match read_target(sample) {
            Ok(bytes) => ipa::handle_request(&req, &bytes),
            Err(e) => WorkerResponse::Error(e),
        },
        Ok(_) => WorkerResponse::Error(TypedError::new(
            ErrorCode::Unsupported,
            ipa::detail::REQUEST,
        )),
    };
    let frame = resp
        .encode_frame()
        .or_else(|_| WorkerResponse::Error(TypedError::new(ErrorCode::Internal, 1)).encode_frame())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    output.write_all(&frame)?;
    output.flush()
}

fn main() -> ExitCode {
    let cmd = match parse_args(std::env::args_os().skip(1)) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("w-apple: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let result = match cmd {
        Cmd::Help => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Cmd::Version => {
            println!("w-apple {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Cmd::Wire(sample) => {
            return match wire(&sample, io::stdin().lock(), io::stdout().lock()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => {
                    eprintln!("w-apple: wire output failed");
                    ExitCode::from(1)
                }
            };
        }
        Cmd::Analyze(path) => read_target(&path).map(|b| analyze(&b).to_json()),
        Cmd::Ipsw(cfg, path) => ipsw::run(&cfg, &path).map(|r| {
            let mut j = JsonOut::new();
            r.write_json(&mut j);
            j.into_string()
        }),
    };
    match result {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("w-apple: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};

    use lyse_proto::id::{BinarySha256, Sha256};
    use lyse_proto::wire::{ContainerKind, MAX_FRAME_LEN};
    use w_apple::ipa::fixture::demo_ipa;

    use super::*;

    fn args(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_commands() {
        assert!(matches!(
            parse_args(args(&["analyze", "x"])),
            Ok(Cmd::Analyze(_))
        ));
        assert!(matches!(
            parse_args(args(&["ipsw", "--bin", "/b", "--timeout-ms", "7", "x"])),
            Ok(Cmd::Ipsw(c, _)) if c.timeout == Duration::from_millis(7)
        ));
        assert!(parse_args(args(&["analyze"])).is_err());
        assert!(parse_args(args(&["analyze", "--quota", "f"])).is_err());
        assert!(parse_args(args(&["analyze", "a", "b"])).is_err());
        assert!(parse_args(args(&["nope"])).is_err());
        for a in [
            &["--wire", "--sample", "/s"][..],
            &["wire", "--sample", "/s"],
        ] {
            assert!(matches!(parse_args(args(a)), Ok(Cmd::Wire(p)) if p == Path::new("/s")));
        }
        for a in [
            &["--wire"][..],
            &["--wire", "--sample"],
            &["--wire", "--sample", "a", "--sample", "b"],
            &["--wire", "--sample", "a", "extra"],
            &["wire", "--quota", "1", "--sample", "a"],
        ] {
            assert!(parse_args(args(a)).is_err());
        }
    }

    /// A sample file removed on drop.
    struct Sample(PathBuf);

    impl Sample {
        fn new(tag: &str, bytes: &[u8]) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = std::env::temp_dir().join(format!(
                "w-apple-wire-{tag}-{}-{nanos}.ipa",
                std::process::id()
            ));
            std::fs::write(&p, bytes).unwrap();
            Self(p)
        }
    }

    impl Drop for Sample {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn inspect_req(bytes: &[u8]) -> WorkerRequest {
        WorkerRequest::InspectIpa {
            binary_sha256: BinarySha256::digest(bytes),
            file_size: bytes.len() as u64,
        }
    }

    fn extract_req(entry_index: u32, offset: u64, max_len: u32) -> WorkerRequest {
        WorkerRequest::ExtractContainerSlice {
            kind: ContainerKind::Ipa,
            entry_index,
            offset,
            max_len,
        }
    }

    fn decode(out: &[u8]) -> WorkerResponse {
        WorkerResponse::decode_frame(out, MAX_FRAME_LEN).unwrap()
    }

    fn in_process(sample: &Path, input: &[u8]) -> WorkerResponse {
        let mut out = Vec::new();
        wire(sample, input, &mut out).unwrap();
        decode(&out)
    }

    #[test]
    fn wire_answers_one_frame() {
        let ipa = demo_ipa(0);
        let s = Sample::new("inproc", &ipa);
        let req = inspect_req(&ipa).encode_frame().unwrap();
        assert!(matches!(
            in_process(&s.0, &req),
            WorkerResponse::MobileContainerResult(f) if f.embedded_slices.len() == 2
        ));
        let err = |code, d| WorkerResponse::Error(TypedError::new(code, d));
        assert_eq!(in_process(&s.0, b""), err(ErrorCode::InvalidRequest, 0));
        assert_eq!(
            in_process(&s.0, b"\x05\0\0\0\xff\xff\xff\xff\xff"),
            err(ErrorCode::InvalidRequest, 0)
        );
        let other = WorkerRequest::SliceScan {
            binary_sha256: BinarySha256::digest(&ipa),
            file_size: ipa.len() as u64,
        };
        assert_eq!(
            in_process(&s.0, &other.encode_frame().unwrap()),
            err(ErrorCode::Unsupported, 2)
        );
        let missing = s.0.with_extension("missing");
        assert_eq!(in_process(&missing, &req), err(ErrorCode::NotFound, 1));
    }

    /// The built `w-apple` binary next to this test executable (`cargo test`
    /// builds it for the package's integration tests), else a fresh build.
    fn worker_bin() -> PathBuf {
        let exe = std::env::current_exe().unwrap();
        let dir = exe.parent().and_then(Path::parent).unwrap();
        let bin = dir.join(format!("w-apple{}", std::env::consts::EXE_SUFFIX));
        if bin.is_file() {
            return bin;
        }
        let target = dir.join("w-apple-wire-test");
        let status = Command::new(env!("CARGO"))
            .args(["build", "--quiet", "--bin", "w-apple", "--manifest-path"])
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
            .arg("--target-dir")
            .arg(&target)
            .status()
            .unwrap();
        assert!(status.success(), "cargo build --bin w-apple failed");
        target.join("debug").join("w-apple")
    }

    fn subprocess(bin: &Path, flag: &str, sample: &Path, req: &WorkerRequest) -> WorkerResponse {
        let mut child = Command::new(bin)
            .args([flag, "--sample"])
            .arg(sample)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&req.encode_frame().unwrap())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        assert!(out.stderr.is_empty());
        decode(&out.stdout)
    }

    #[test]
    fn wire_subprocess_inspects_and_extracts() {
        let bin = worker_bin();
        let ipa = demo_ipa(0);
        let s = Sample::new("sub", &ipa);
        let WorkerResponse::MobileContainerResult(f) =
            subprocess(&bin, "--wire", &s.0, &inspect_req(&ipa))
        else {
            panic!("expected container facts");
        };
        let primary = f.embedded_slices.iter().find(|s| s.is_primary).unwrap();
        let mut bytes = Vec::new();
        loop {
            let req = extract_req(primary.entry_index, bytes.len() as u64, 4096);
            let WorkerResponse::SliceChunk { bytes: chunk, eof } =
                subprocess(&bin, "wire", &s.0, &req)
            else {
                panic!("expected a chunk");
            };
            bytes.extend_from_slice(&chunk);
            if eof {
                break;
            }
        }
        assert_eq!(bytes.len() as u64, primary.uncompressed_size);
        assert_eq!(Sha256::digest(&bytes), primary.sha256);

        let enc = demo_ipa(1);
        let e = Sample::new("enc", &enc);
        let fairplay = WorkerResponse::Error(TypedError::new(ErrorCode::FairplayEncrypted, 1));
        assert_eq!(
            subprocess(&bin, "--wire", &e.0, &inspect_req(&enc)),
            fairplay
        );
        assert_eq!(
            subprocess(
                &bin,
                "--wire",
                &e.0,
                &extract_req(primary.entry_index, 0, 64)
            ),
            fairplay
        );
    }
}
