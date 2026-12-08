#![forbid(unsafe_code)]

//! Candidate-only `compile_error` diagnostics for `lyse check` and `lyse claim --check`
//! (INV-ATT-5, F12).
//!
//! When a check comes back `inconclusive(compile_error)`, the agent's own C source is
//! run through a bounded local `clang -fsyntax-only` so the first compiler errors can be
//! shown next to the generic freestanding hint. Only the candidate string reaches clang,
//! on stdin: no target binary, workspace file, or target byte is ever passed or read.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use lyse_proto::claim::{ImplClaimValue, validate_impl};

/// Longest the local syntax check may run.
pub const CLANG_TIMEOUT: Duration = Duration::from_secs(3);
/// Most compiler error lines shown.
const MAX_ERROR_LINES: usize = 5;
/// Most bytes of compiler error text shown, over all lines.
const MAX_ERROR_BYTES: usize = 600;
/// Most stderr bytes kept from clang.
const MAX_STDERR_BYTES: usize = 64 * 1024;

/// The headers `w-verify` prepends to every candidate (`CANDIDATE_PREAMBLE`). The
/// `#line 1` after them keeps line numbers relative to the candidate's own text.
const PREAMBLE: &str = "#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n#include <limits.h>\n#line 1\n";

/// Flags mirroring the `w-verify` compile (`-std=c17 -ffreestanding`, no libc headers),
/// reading the source from stdin. `-nostdlibinc` keeps only clang's own freestanding
/// headers (`stdint.h`, `stddef.h`, `stdbool.h`, `limits.h`).
pub const CLANG_ARGS: [&str; 10] = [
    "-fsyntax-only",
    "-ffreestanding",
    "-nostdlibinc",
    "-std=c17",
    "-fno-color-diagnostics",
    "-fno-caret-diagnostics",
    "-fno-gnu-inline-asm",
    "-fno-ms-extensions",
    "-x",
    "c",
];

/// Environment variables that could add include paths or flags to clang.
const AMBIENT_COMPILER_ENV: [&str; 7] = [
    "NIX_CFLAGS_COMPILE",
    "NIX_LDFLAGS",
    "CPATH",
    "C_INCLUDE_PATH",
    "CPLUS_INCLUDE_PATH",
    "OBJC_INCLUDE_PATH",
    "CCC_OVERRIDE_OPTIONS",
];

/// `# compile_error: ...` lines for a candidate whose check ended in `compile_error`.
///
/// Empty when no local clang can run (or it times out): the generic hint then stands
/// alone.
pub fn candidate_diagnostics(source: &str) -> Vec<String> {
    let probe = ImplClaimValue {
        source: source.to_string(),
        stub_spec: Vec::new(),
        input_domain: Vec::new(),
    };
    // The construct check also gates clang: an accepted source includes only the four
    // freestanding headers, so clang never opens a file named by the candidate.
    if let Err(e) = validate_impl(&probe) {
        return vec![format!(
            "# compile_error: freestanding or disallowed construct check failed ({e})"
        )];
    }
    let Some(result) = run_clang(source) else {
        return Vec::new();
    };
    let errors = error_lines(&result.stderr);
    if !errors.is_empty() {
        return errors
            .into_iter()
            .map(|l| format!("# compile_error: {l}"))
            .collect();
    }
    if result.success {
        return vec![
            "# compile_error: syntax OK locally; freestanding or disallowed construct check failed in the verifier (extern callee or global, libc symbol, asm)".to_string(),
        ];
    }
    Vec::new()
}

struct ClangResult {
    success: bool,
    stderr: String,
}

/// `$LYSE_VERIFY_CLANG`, else `clang` from `PATH`.
pub fn clang_program() -> PathBuf {
    std::env::var_os("LYSE_VERIFY_CLANG")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("clang"))
}

/// The syntax-check command: [`CLANG_ARGS`] plus `-` (stdin), and nothing else.
fn clang_command() -> Command {
    let mut cmd = Command::new(clang_program());
    cmd.args(CLANG_ARGS).arg("-");
    for var in AMBIENT_COMPILER_ENV {
        cmd.env_remove(var);
    }
    // A neutral working directory: nothing of the workspace is in reach.
    cmd.current_dir(std::env::temp_dir());
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    cmd
}

/// Run clang on `source` (with [`PREAMBLE`]) via stdin, bounded by [`CLANG_TIMEOUT`].
fn run_clang(source: &str) -> Option<ClangResult> {
    let mut child = clang_command().spawn().ok()?;
    let mut stdin = child.stdin.take()?;
    let text = format!("{PREAMBLE}{source}\n");
    let writer = thread::spawn(move || {
        let _ = stdin.write_all(text.as_bytes());
    });
    let stderr = child.stderr.take()?;
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.take(MAX_STDERR_BYTES as u64).read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + CLANG_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let status = status?;
    let _ = writer.join();
    let err = reader.join().unwrap_or_default();
    Some(ClangResult {
        success: status.success(),
        stderr: String::from_utf8_lossy(&err).into_owned(),
    })
}

/// Up to [`MAX_ERROR_LINES`] `L:C: error: ...` lines from clang's stderr, at most
/// [`MAX_ERROR_BYTES`] in total, with file paths removed.
fn error_lines(stderr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut total = 0usize;
    for line in stderr.lines() {
        let Some(clean) = scrub_error_line(line) else {
            continue;
        };
        let room = MAX_ERROR_BYTES.saturating_sub(total);
        if room < 16 || out.len() == MAX_ERROR_LINES {
            break;
        }
        let clean = truncate_chars(&clean, room);
        total += clean.len();
        out.push(clean);
    }
    out
}

/// `L:C: error: msg` for a clang error line on the candidate (`<stdin>:L:C: error: msg`),
/// `<header>:L:C: error: msg` for one in a freestanding header (base name only), and
/// `error: msg` for one without a location. Any other line is `None`.
fn scrub_error_line(line: &str) -> Option<String> {
    let line = line.trim_end();
    for kind in ["error: ", "fatal error: "] {
        if let Some(msg) = line.strip_prefix(kind) {
            return Some(format!("{kind}{}", scrub_paths(msg)));
        }
    }
    let (loc, kind, msg) = ["fatal error: ", "error: "].iter().find_map(|kind| {
        let pos = line.find(&format!(": {kind}"))?;
        Some((&line[..pos], *kind, &line[pos + 2 + kind.len()..]))
    })?;
    // `file:L:C` (or `file:L`): the line and column must be numbers.
    let mut parts = loc.rsplitn(3, ':');
    let col = parts.next()?;
    let row = parts.next()?;
    let file = parts.next();
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (file, row, col) = match file {
        Some(f) if numeric(row) && numeric(col) => (f, row, Some(col)),
        _ if numeric(col) => (loc.rsplit_once(':')?.0, col, None),
        _ => return None,
    };
    let file = file.rsplit(['/', '\\']).next().unwrap_or(file);
    let prefix = if file == "<stdin>" || file == "-" {
        String::new()
    } else {
        format!("{file}:")
    };
    let pos = match col {
        Some(c) => format!("{row}:{c}"),
        None => row.to_string(),
    };
    Some(format!("{prefix}{pos}: {kind}{}", scrub_paths(msg)))
}

/// Replace absolute paths inside a message by their base name.
fn scrub_paths(msg: &str) -> String {
    msg.split(' ')
        .map(|word| {
            let (lead, rest) = word.split_at(word.find(['/', '\\']).unwrap_or(word.len()));
            if rest.len() > 1 && (lead.is_empty() || lead.ends_with(['\'', '"', '<', '('])) {
                let base = rest.rsplit(['/', '\\']).next().unwrap_or("");
                format!("{lead}{base}")
            } else {
                word.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max.saturating_sub(2);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}..", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_locations_and_paths() {
        assert_eq!(
            scrub_error_line("<stdin>:3:14: error: expected ';' after return statement").as_deref(),
            Some("3:14: error: expected ';' after return statement")
        );
        assert_eq!(
            scrub_error_line(
                "/nix/store/abc-clang/lib/clang/19/include/stdint.h:12:3: error: unknown type name 'x'"
            )
            .as_deref(),
            Some("stdint.h:12:3: error: unknown type name 'x'")
        );
        assert_eq!(
            scrub_error_line("<stdin>:2:10: fatal error: 'stdio.h' file not found").as_deref(),
            Some("2:10: fatal error: 'stdio.h' file not found")
        );
        assert_eq!(
            scrub_error_line("error: unable to open '/Users/x/ws/secret.bin'").as_deref(),
            Some("error: unable to open 'secret.bin'")
        );
        // Warnings, notes, source snippets, and summary lines are dropped.
        for line in [
            "<stdin>:1:5: warning: unused variable 'x'",
            "<stdin>:1:5: note: previous definition is here",
            "    error: return 1;",
            "1 error generated.",
            "",
        ] {
            assert_eq!(scrub_error_line(line), None, "{line}");
        }
    }

    #[test]
    fn caps_line_count_and_bytes() {
        let many: String = (1..=9)
            .map(|i| format!("<stdin>:{i}:1: error: {}\n", "x".repeat(40)))
            .collect();
        let lines = error_lines(&many);
        assert_eq!(lines.len(), MAX_ERROR_LINES);
        assert_eq!(lines[0], format!("1:1: error: {}", "x".repeat(40)));
        let long: String = (1..=4)
            .map(|i| format!("<stdin>:{i}:1: error: {}\n", "y".repeat(400)))
            .collect();
        let lines = error_lines(&long);
        assert!(lines.iter().map(String::len).sum::<usize>() <= MAX_ERROR_BYTES);
        assert_eq!(lines.len(), 2);
        assert!(
            !lines[0].ends_with("..") && lines[1].ends_with(".."),
            "{lines:?}"
        );
    }

    /// The command handed to clang carries only fixed flags and `-` (stdin): no path.
    #[test]
    fn clang_command_names_no_file() {
        let cmd = clang_command();
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let mut want: Vec<String> = CLANG_ARGS.iter().map(|s| (*s).to_string()).collect();
        want.push("-".to_string());
        assert_eq!(args, want);
        assert!(args.iter().all(|a| !a.contains('/')));
        assert_eq!(cmd.get_current_dir(), Some(std::env::temp_dir().as_path()));
    }

    #[test]
    fn disallowed_constructs_are_reported_without_clang() {
        let d = candidate_diagnostics("#include <stdio.h>\nint f(void) { return 0; }\n");
        assert_eq!(d.len(), 1);
        assert!(
            d[0].starts_with("# compile_error: freestanding or disallowed construct check failed"),
            "{d:?}"
        );
    }

    /// With a local clang, a missing semicolon yields its exact `line:col: error:` line.
    #[test]
    fn syntax_error_is_located_when_clang_is_available() {
        if Command::new(clang_program())
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipped: no clang");
            return;
        }
        let d = candidate_diagnostics("uint32_t f(uint32_t a) {\n    return a + 1\n}\n");
        assert_eq!(
            d.first().map(String::as_str),
            Some("# compile_error: 2:17: error: expected ';' after return statement"),
            "{d:?}"
        );
        let ok = candidate_diagnostics("uint32_t f(uint32_t a) { return a + 1; }\n");
        assert_eq!(ok.len(), 1);
        assert!(ok[0].contains("syntax OK locally"), "{ok:?}");
    }
}
