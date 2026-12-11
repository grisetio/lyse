#![forbid(unsafe_code)]

//! Optional single-tool `lyse(command)` MCP / JSON-RPC 2.0 stdio shim (`ARCHITECTURE.md` §3.1, §9.4).
//!
//! Security and supply-chain properties:
//! - `#![forbid(unsafe_code)]`
//! - Zero external crates beyond `std` and `lyse-proto` (zero `serde`).
//! - Exposes **exactly one tool**: `lyse`, called with either `command: string` or a read-only
//!   batch `commands: string[]` (1..=8 entries; with 2+ entries, verbs are limited to
//!   [`READ_ONLY_VERBS`], while a single entry may use any allowed verb, like `command`).
//! - **Never invokes a shell** (`sh -c` is forbidden): tokenizes every command in Rust with strict
//!   quoting rules, rejects shell metacharacters, enforces the closed 14-verb allowlist and per-verb
//!   flag allowlist, and executes `lyse` directly via `Command::new(&lyse_bin).args(&argv)` with
//!   bounded timeout and bounded output cap.
//! - Supports both newline-delimited JSON-RPC and `Content-Length` stdio framing.

use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use lyse_proto::exit_code::ExitCode;

/// MCP protocol version advertised when the client does not request a specific string.
pub const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Maximum JSON-RPC request frame size accepted on stdio (256 KiB).
pub const MAX_RPC_FRAME_BYTES: usize = 256 * 1024;

/// Maximum length of the `command` string passed to `lyse(command)` (128 KiB).
pub const MAX_COMMAND_BYTES: usize = 128 * 1024;

/// Maximum tokenized argument count for one `lyse(command)` invocation.
pub const MAX_COMMAND_ARGS: usize = 256;

/// Default wall-clock execution timeout per `lyse` invocation.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(180);

/// Default output byte cap (32 KiB, matching `INV-OUT-1`).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 32 * 1024;

/// Description of the single `lyse` tool (kept short: it is sent on every `tools/list`).
/// Mirrors the `tips:` lines of `lyse status`; at most 820 bytes (hard limit 850).
pub const TOOL_DESCRIPTION: &str = "One lyse verb (open status view q query diff mem claim check run dossier calc solve eval) \
as `command`; <=8 read-only as `commands: [...]`. \
Redacted: sym@/str@, fn.name=sub_<va>. \
First dossier 0xVA|--audit|--diff <ws> (algo/vuln tags), \
then view 0xVA --c before --asm (--depth 2 --rodata --deref-syms --lines --outline --t3); \
view --match <name>|--all --c; view idx/functions.tsv|idx/strings.tsv --match s; \
query paths --to <imp|0xA>|consts <hex|0xIMM|text>|suspicious, q '<sql>'; \
mem 0xVA <len> --u8|--u32|--u64|--ascii; \
diff [<ws_old>] (status: sibling_ws); open <bin> --preanalyze; \
view/claim/check block (--no-wait: id). \
solve 0xVA [--summary|--in buf0:16 --ascii]; \
claim impl 0xA '<C>' --check equiv; \
calc 'void calc(){out_hex(p,n);out_u64(v);}' [--ascii]; \
both: --data 0xVA:BYTES[:u8|u32|u64] as dat_<va>.";

/// Exact 14 allowed `lyse` CLI verbs (`ARCHITECTURE.md` §3.1, plus `query`, `diff`, `dossier`,
/// `calc`, `solve` and `eval`).
pub const ALLOWED_VERBS: [&str; 14] = [
    "open", "status", "view", "q", "query", "diff", "mem", "claim", "check", "run", "dossier",
    "calc", "solve", "eval",
];

/// Verbs allowed inside a `commands` batch of 2+ entries: every allowed verb except the
/// mutating `open`, `claim`, `check` and `run` and the code-executing `calc` and `eval`,
/// which must run alone (via `command`, or as the only entry of `commands`). `solve` is
/// pure-static: it lifts and solves without running target code.
pub const READ_ONLY_VERBS: [&str; 8] = [
    "status", "view", "q", "query", "mem", "diff", "dossier", "solve",
];

/// Maximum number of entries in one `commands` batch.
pub const MAX_BATCH_COMMANDS: usize = 8;

/// Deepest call-graph slice accepted by `view --depth` and `dossier --depth`.
const MAX_SLICE_DEPTH: u8 = 3;

/// Longest rendering of one batch entry's argv inside its `=== [i/N] ... ===` header.
const MAX_BATCH_HEADER_ARGS_BYTES: usize = 120;

/// Bytes of the combined batch output kept free for the closing `# batch:` summary line.
const BATCH_SUMMARY_RESERVE: usize = 64;

const TRUNCATION_NOTE: &str = "# lyse-shim: output truncated at byte cap\n";
const TIMEOUT_NOTE: &str = "E_TIMEOUT: lyse invocation exceeded wall-clock timeout\n";

/// Configuration for [`ShimServer`].
#[derive(Debug, Clone)]
pub struct ShimConfig {
    pub lyse_bin: PathBuf,
    pub timeout: Duration,
    pub max_output_bytes: usize,
}

impl Default for ShimConfig {
    fn default() -> Self {
        Self {
            lyse_bin: PathBuf::from("lyse"),
            timeout: DEFAULT_TIMEOUT,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

/// Errors produced while safely tokenizing and validating a `lyse(command)` string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseCommandError {
    Empty,
    CommandTooLong,
    TooManyArgs,
    ControlCharacter,
    ShellMetacharacter(char),
    UnclosedQuote,
    InvalidEscape,
    DisallowedVerb(String),
    DisallowedFlag(String),
    MissingFlagValue(String),
    /// `(flag, expected)`: the flag's value is malformed.
    InvalidFlagValue(String, &'static str),
    InvalidWsPrefix,
    /// `(verb, arg)`: a positional argument beyond what the verb accepts.
    ExtraArgument(&'static str, String),
}

impl fmt::Display for ParseCommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("E_INVALID_REQUEST: empty lyse command"),
            Self::CommandTooLong => f.write_str("E_SIZE_LIMIT_EXCEEDED: command exceeds size cap"),
            Self::TooManyArgs => f.write_str("E_SIZE_LIMIT_EXCEEDED: command exceeds argument cap"),
            Self::ControlCharacter => {
                f.write_str("E_INVALID_REQUEST: control characters are forbidden in command")
            }
            Self::ShellMetacharacter(c) => {
                write!(f, "E_INVALID_REQUEST: disallowed shell metacharacter '{c}'")
            }
            Self::UnclosedQuote => f.write_str("E_INVALID_REQUEST: unclosed quote in command"),
            Self::InvalidEscape => f.write_str("E_INVALID_REQUEST: invalid escape sequence"),
            Self::DisallowedVerb(v) => write!(
                f,
                "E_INVALID_REQUEST: disallowed verb '{v}' (allowed: {})",
                ALLOWED_VERBS.join("|")
            ),
            Self::DisallowedFlag(flag) => {
                write!(f, "E_INVALID_REQUEST: disallowed flag '{flag}'")
            }
            Self::MissingFlagValue(flag) => {
                write!(f, "E_INVALID_REQUEST: flag '{flag}' requires a value")
            }
            Self::InvalidFlagValue(flag, expected) => {
                write!(
                    f,
                    "E_INVALID_REQUEST: invalid value for '{flag}' (expected {expected})"
                )
            }
            Self::InvalidWsPrefix => {
                f.write_str("E_INVALID_REQUEST: --ws prefix must be 1..=64 hex characters")
            }
            Self::ExtraArgument(verb, arg) => {
                let arg = arg.escape_debug();
                let expected = if *verb == "calc" {
                    "pass the whole C17 source as one quoted argument"
                } else {
                    "pass one function 0xVA"
                };
                write!(
                    f,
                    "E_INVALID_REQUEST: unexpected extra argument '{arg}' for '{verb}' ({expected})"
                )
            }
        }
    }
}

impl std::error::Error for ParseCommandError {}

/// Safely tokenize and validate a `lyse(command)` string into an argv slice WITHOUT any shell.
///
/// Enforces:
/// - No control characters (`\0`, `\r`, etc.); a newline or tab is accepted only inside a
///   quoted argument, never as an unquoted separator.
/// - No unquoted shell metacharacters (`; | & $ \` < > ( ) { } * ? ~ ! \`), and no `$` / `` ` ``
///   inside double quotes or `$(` / `` ` `` anywhere.
/// - Optional single leading `"lyse"` token stripped.
/// - Optional leading `--ws <hex>` (or `--ws=<hex>`) validated before the verb.
/// - Verb MUST be one of the 12 allowed verbs: `open`, `status`, `view`, `q`, `query`, `diff`,
///   `mem`, `claim`, `check`, `run`, `dossier`, `calc`.
/// - Every flag token MUST be in the closed per-verb allowlist, and flags with a structured
///   value (`--ws`, `--depth 0..=3`, `dossier --lines START[:END]`, `dossier --diff <hex>`,
///   `calc`/`claim --data [NAME=]0xVA:LEN[:TYPE]`) are validated here.
/// - `calc` takes at most one positional (the inline C17 source), repeatable `--data <spec>`
///   and `-h`/`--help`; its `--src <file|->` form is rejected because an MCP caller has no
///   stdin to pipe.
pub fn parse_lyse_command(command: &str) -> Result<Vec<String>, ParseCommandError> {
    if command.len() > MAX_COMMAND_BYTES {
        return Err(ParseCommandError::CommandTooLong);
    }

    let mut raw_tokens = tokenize_safe(command)?;
    if raw_tokens.is_empty() {
        return Err(ParseCommandError::Empty);
    }

    // Allow optional exact leading `"lyse"` token (never a path).
    if raw_tokens[0] == "lyse" {
        raw_tokens.remove(0);
    }
    if raw_tokens.is_empty() {
        return Err(ParseCommandError::Empty);
    }

    // Parse optional leading `--ws <prefix>` or `--ws=<prefix>` before the verb.
    // A lone `--help`/`-h` asks `lyse` for its usage text.
    if raw_tokens.len() == 1 && matches!(raw_tokens[0].as_str(), "--help" | "-h") {
        return Ok(raw_tokens);
    }
    let mut idx = 0usize;
    while idx < raw_tokens.len() && raw_tokens[idx].starts_with('-') {
        let tok = &raw_tokens[idx];
        if tok == "--ws" {
            let Some(val) = raw_tokens.get(idx + 1) else {
                return Err(ParseCommandError::MissingFlagValue("--ws".to_string()));
            };
            validate_hex_prefix(val)?;
            idx += 2;
        } else if let Some(val) = tok.strip_prefix("--ws=") {
            validate_hex_prefix(val)?;
            idx += 1;
        } else {
            return Err(ParseCommandError::DisallowedFlag(tok.clone()));
        }
    }

    if idx >= raw_tokens.len() {
        return Err(ParseCommandError::Empty);
    }

    let verb = raw_tokens[idx].as_str();
    if !ALLOWED_VERBS.contains(&verb) {
        return Err(ParseCommandError::DisallowedVerb(verb.to_string()));
    }

    // Validate all remaining flags strictly against the verb's closed allowlist.
    let mut positionals = 0usize;
    let mut i = idx + 1;
    while i < raw_tokens.len() {
        let tok = &raw_tokens[i];
        if tok.starts_with('-') {
            if tok == "--" || tok == "-" {
                return Err(ParseCommandError::DisallowedFlag(tok.clone()));
            }
            if let Some((flag, val)) = tok.split_once('=') {
                if !verb_flag_takes_value(verb, flag) {
                    return Err(ParseCommandError::DisallowedFlag(tok.clone()));
                }
                if val.is_empty() {
                    return Err(ParseCommandError::MissingFlagValue(flag.to_string()));
                }
                validate_flag_value(verb, flag, val)?;
                i += 1;
            } else if verb_flag_is_bool(verb, tok) {
                i += 1;
            } else if verb_flag_takes_value(verb, tok) {
                let Some(val) = raw_tokens.get(i + 1) else {
                    return Err(ParseCommandError::MissingFlagValue(tok.clone()));
                };
                validate_flag_value(verb, tok, val)?;
                i += 2;
            } else {
                return Err(ParseCommandError::DisallowedFlag(tok.clone()));
            }
        } else {
            positionals += 1;
            if verb == "calc" && positionals > 1 {
                return Err(ParseCommandError::ExtraArgument("calc", tok.clone()));
            }
            // `solve` and `eval` take exactly one function VA.
            let single: Option<&'static str> = match verb {
                "solve" => Some("solve"),
                "eval" => Some("eval"),
                _ => None,
            };
            if let Some(verb) = single
                && positionals > 1
            {
                return Err(ParseCommandError::ExtraArgument(verb, tok.clone()));
            }
            i += 1;
        }
    }

    Ok(raw_tokens)
}

fn validate_hex_prefix(val: &str) -> Result<(), ParseCommandError> {
    if !is_hex_prefix(val) {
        return Err(ParseCommandError::InvalidWsPrefix);
    }
    Ok(())
}

fn is_hex_prefix(val: &str) -> bool {
    !val.is_empty() && val.len() <= 64 && val.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validate the value of a value-taking `flag` of `verb`, mirroring the `lyse` CLI parsers
/// for the structured ones. Free-form values (`--match`, `--to`, ...) pass through unchanged.
fn validate_flag_value(verb: &str, flag: &str, val: &str) -> Result<(), ParseCommandError> {
    let invalid = |expected| {
        Err(ParseCommandError::InvalidFlagValue(
            flag.to_string(),
            expected,
        ))
    };
    match (verb, flag) {
        (_, "--ws") => validate_hex_prefix(val),
        ("view" | "dossier", "--depth") => {
            if parse_decimal(val).is_some_and(|d| d <= usize::from(MAX_SLICE_DEPTH)) {
                Ok(())
            } else {
                invalid("0..=3")
            }
        }
        ("dossier", "--lines") => {
            if is_line_range(val) {
                Ok(())
            } else {
                invalid("START[:END], 1-based, START <= END")
            }
        }
        ("dossier", "--diff") => {
            if is_hex_prefix(val) {
                Ok(())
            } else {
                invalid("a workspace id of 1..=64 hex characters")
            }
        }
        ("calc" | "claim", "--data") => {
            if is_data_spec(val) {
                Ok(())
            } else {
                invalid(
                    "[NAME=]0xVA:LEN[:TYPE]: NAME a C identifier of 1..=32 chars, VA 1..=16 hex \
                     digits, LEN a byte count 1..=16384, TYPE u8|u16|u32|u64|u16le|u32le|u64le|u16be|u32be|u64be",
                )
            }
        }
        _ => Ok(()),
    }
}

/// Largest byte length one `--data` spec may bind (the CLI's per-spec cap).
const MAX_DATA_LEN: usize = 16 * 1024;

/// Element types a `--data` spec may request.
const DATA_TYPES: [&str; 10] = [
    "u8", "u16", "u16le", "u32", "u32le", "u64", "u64le", "u16be", "u32be", "u64be",
];

/// `[<ident>=]0x<hex_va>:<dec_len>[:<type>]` (`calc --data` / `claim --data`). Every
/// accepted character is in `[A-Za-z0-9_=:]`, so paths, whitespace and shell
/// metacharacters can never pass.
fn is_data_spec(val: &str) -> bool {
    let rest = match val.split_once('=') {
        Some((ident, rest)) => {
            if !is_c_ident(ident) {
                return false;
            }
            rest
        }
        None => val,
    };
    let mut parts = rest.split(':');
    let (Some(va), Some(len)) = (parts.next(), parts.next()) else {
        return false;
    };
    let ty = parts.next();
    if parts.next().is_some() {
        return false;
    }
    let va_ok = va
        .strip_prefix("0x")
        .or_else(|| va.strip_prefix("0X"))
        .is_some_and(|h| (1..=16).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_hexdigit()));
    let len_ok =
        len.len() <= 5 && parse_decimal(len).is_some_and(|n| (1..=MAX_DATA_LEN).contains(&n));
    va_ok && len_ok && ty.is_none_or(|t| DATA_TYPES.contains(&t))
}

/// `[A-Za-z_][A-Za-z0-9_]*`, 1..=32 bytes.
fn is_c_ident(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len())
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// Plain ASCII decimal (no sign, no whitespace), as `usize`.
fn parse_decimal(val: &str) -> Option<usize> {
    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    val.parse().ok()
}

/// `START`, `START:` or `START:END` with `1 <= START <= END` (the CLI's `LineRange`).
fn is_line_range(val: &str) -> bool {
    let (start, end) = match val.split_once(':') {
        Some((a, "")) => (a, None),
        Some((a, b)) => (a, Some(b)),
        None => (val, None),
    };
    let Some(start) = parse_decimal(start).filter(|s| *s >= 1) else {
        return false;
    };
    match end {
        None => true,
        Some(end) => parse_decimal(end).is_some_and(|e| e >= start),
    }
}

/// The verb of an argv already accepted by [`parse_lyse_command`] (skipping a leading
/// `--ws <prefix>` / `--ws=<prefix>`). `None` for a lone `--help`/`-h`.
fn command_verb(argv: &[String]) -> Option<&str> {
    let mut idx = 0usize;
    while let Some(tok) = argv.get(idx) {
        match tok.as_str() {
            "--ws" => idx += 2,
            t if t.starts_with("--ws=") => idx += 1,
            "--help" | "-h" => return None,
            verb => return Some(verb),
        }
    }
    None
}

fn verb_flag_is_bool(verb: &str, flag: &str) -> bool {
    if matches!(flag, "--help" | "-h") {
        return ALLOWED_VERBS.contains(&verb);
    }
    match verb {
        "open" => matches!(flag, "--wait" | "--preanalyze"),
        "view" => matches!(
            flag,
            "--c"
                | "--asm"
                | "--wait"
                | "--no-wait"
                | "--outline"
                | "--t3"
                | "--verify"
                | "--ctx"
                | "--no-ctx"
                | "--deref-strings"
                | "--deref-syms"
                | "--deref"
                | "--referenced"
                | "--app-only"
                | "--all"
                | "--rodata"
        ),
        "q" | "query" => matches!(flag, "--verify" | "--header" | "--hex"),
        "diff" => matches!(flag, "--c" | "--asm"),
        "mem" => matches!(
            flag,
            "--ascii" | "--hex" | "--u8" | "--u16" | "--u32" | "--u64" | "--be"
        ),
        "claim" => matches!(
            flag,
            "--propose-human" | "--wait" | "--no-wait" | "--dry-run"
        ),
        "check" => matches!(flag, "--wait" | "--no-wait"),
        "run" => matches!(flag, "--entry" | "--wait"),
        "status" => matches!(flag, "--verify"),
        "dossier" => matches!(flag, "--audit"),
        // `calc` accepts only `-h`/`--help` (handled above).
        "calc" => false,
        "solve" => matches!(flag, "--summary" | "--ascii"),
        "eval" => matches!(flag, "--probe" | "--ascii"),
        _ => false,
    }
}

fn verb_flag_takes_value(verb: &str, flag: &str) -> bool {
    if flag == "--ws" {
        return true;
    }
    match verb {
        "open" => matches!(flag, "--timeout"),
        "view" => matches!(
            flag,
            "--timeout" | "--max-bytes" | "--lines" | "--match" | "--sort" | "--depth"
        ),
        "q" => false,
        "query" => matches!(flag, "--to" | "--max-depth" | "--limit"),
        "diff" => matches!(flag, "--fn"),
        "mem" => matches!(flag, "--max-bytes"),
        "claim" => matches!(
            flag,
            "--retract"
                | "--base-rev"
                | "--tag"
                | "--file"
                | "--src"
                | "--domain"
                | "--stub"
                | "--check"
                | "--timeout"
                | "--from"
                | "--to"
                | "--data"
        ),
        "check" => matches!(flag, "--mode" | "--timeout"),
        "run" => matches!(
            flag,
            "--bp" | "--mem" | "--regs" | "--max-stops" | "--timeout-ms" | "--backend"
        ),
        "status" => false,
        "dossier" => matches!(flag, "--depth" | "--diff" | "--lines"),
        // No `--src <file|->`: the source must be the inline positional. `--data` (repeatable)
        // binds target bytes; its value is a flag value, never the C17 positional.
        "calc" => matches!(flag, "--data"),
        "solve" => matches!(
            flag,
            "--in" | "--ret" | "--ret-ne" | "--out" | "--timeout-ms" | "--max-steps"
        ),
        "eval" => matches!(flag, "--in" | "--tap" | "--capture" | "--max-insns"),
        _ => false,
    }
}

fn is_unquoted_shell_meta(c: char) -> bool {
    matches!(
        c,
        ';' | '|'
            | '&'
            | '$'
            | '`'
            | '<'
            | '>'
            | '('
            | ')'
            | '{'
            | '}'
            | '*'
            | '?'
            | '~'
            | '!'
            | '\\'
    )
}

fn tokenize_safe(input: &str) -> Result<Vec<String>, ParseCommandError> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Unquoted,
        SingleQuote,
        DoubleQuote,
    }

    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut mode = Mode::Unquoted;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        // Reject ASCII control characters, except tab as an unquoted delimiter and
        // newline or tab inside a quoted argument (multi-line `claim impl` sources).
        if (c as u32) < 0x20 || c == '\x7f' {
            if matches!(c, '\n' | '\t') && mode != Mode::Unquoted {
                cur.push(c);
                continue;
            }
            if c == '\t' && mode == Mode::Unquoted {
                if in_token {
                    tokens.push(std::mem::take(&mut cur));
                    in_token = false;
                    if tokens.len() > MAX_COMMAND_ARGS {
                        return Err(ParseCommandError::TooManyArgs);
                    }
                }
                continue;
            }
            return Err(ParseCommandError::ControlCharacter);
        }

        match mode {
            Mode::Unquoted => match c {
                ' ' => {
                    if in_token {
                        tokens.push(std::mem::take(&mut cur));
                        in_token = false;
                        if tokens.len() > MAX_COMMAND_ARGS {
                            return Err(ParseCommandError::TooManyArgs);
                        }
                    }
                }
                '\'' => {
                    in_token = true;
                    mode = Mode::SingleQuote;
                }
                '"' => {
                    in_token = true;
                    mode = Mode::DoubleQuote;
                }
                _ if is_unquoted_shell_meta(c) => {
                    return Err(ParseCommandError::ShellMetacharacter(c));
                }
                _ => {
                    in_token = true;
                    cur.push(c);
                }
            },
            Mode::SingleQuote => match c {
                '\'' => {
                    mode = Mode::Unquoted;
                }
                '`' => return Err(ParseCommandError::ShellMetacharacter('`')),
                '$' if chars.peek() == Some(&'(') => {
                    return Err(ParseCommandError::ShellMetacharacter('$'));
                }
                _ => cur.push(c),
            },
            Mode::DoubleQuote => match c {
                '"' => {
                    mode = Mode::Unquoted;
                }
                '$' | '`' => return Err(ParseCommandError::ShellMetacharacter(c)),
                '\\' => match chars.next() {
                    Some('"') => cur.push('"'),
                    Some('\\') => cur.push('\\'),
                    _ => return Err(ParseCommandError::InvalidEscape),
                },
                _ => cur.push(c),
            },
        }
    }

    if mode != Mode::Unquoted {
        return Err(ParseCommandError::UnclosedQuote);
    }
    if in_token {
        tokens.push(cur);
        if tokens.len() > MAX_COMMAND_ARGS {
            return Err(ParseCommandError::TooManyArgs);
        }
    }
    Ok(tokens)
}

/// Bounded result of directly invoking `lyse` via `Command::new`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub timed_out: bool,
}

/// Execute `config.lyse_bin` directly with `argv` (NEVER via a shell), enforcing wall-clock
/// timeout and bounded stdout/stderr capture.
pub fn execute_lyse(config: &ShimConfig, argv: &[String]) -> io::Result<ExecOutput> {
    // On Linux, a concurrent fork() in another thread can momentarily inherit a
    // freshly written executable's write fd until execve() closes O_CLOEXEC fds,
    // yielding transient ETXTBSY (ExecutableFileBusy). Retry briefly before failing.
    let mut child = {
        let mut attempt = 0u8;
        loop {
            match Command::new(&config.lyse_bin)
                .args(argv)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(c) => break c,
                Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && attempt < 10 => {
                    attempt += 1;
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
    };

    let cap = config.max_output_bytes.max(1);
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_handle = thread::spawn(move || read_capped(stdout_pipe, cap));
    let err_handle = thread::spawn(move || read_capped(stderr_pipe, cap));

    let deadline = Instant::now() + config.timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait()?;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                thread::sleep(rem.min(Duration::from_millis(5)));
            }
        }
    };

    let (out_bytes, out_trunc) = out_handle.join().unwrap_or_else(|_| (Vec::new(), false));
    let (err_bytes, err_trunc) = err_handle.join().unwrap_or_else(|_| (Vec::new(), false));

    let exit_code = if timed_out {
        ExitCode::Timeout.as_i32()
    } else {
        status.code().unwrap_or(ExitCode::InternalError.as_i32())
    };

    Ok(ExecOutput {
        exit_code,
        stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
        truncated: out_trunc || err_trunc,
        timed_out,
    })
}

fn read_capped<R: Read>(pipe: Option<R>, cap: usize) -> (Vec<u8>, bool) {
    let Some(r) = pipe else {
        return (Vec::new(), false);
    };
    let mut buf = Vec::with_capacity(cap.min(4096));
    let mut limited = r.take((cap as u64).saturating_add(1));
    let _ = limited.read_to_end(&mut buf);
    if buf.len() > cap {
        buf.truncate(cap);
        // Drain any remaining bytes past the cap so the child process does not
        // receive SIGPIPE and exit with a spurious broken-pipe status.
        let mut rest = limited.into_inner();
        let _ = io::copy(&mut rest, &mut io::sink());
        (buf, true)
    } else {
        (buf, false)
    }
}

// ===========================================================================
// Minimal zero-serde JSON parser & emitter (`#![forbid(unsafe_code)]`)
// ===========================================================================

const MAX_JSON_DEPTH: usize = 32;

/// Minimal owned JSON value for JSON-RPC 2.0 / MCP handling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    /// Raw valid JSON number literal (exact roundtrip for JSON-RPC IDs and integers).
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn int(n: i64) -> Self {
        Self::Number(n.to_string())
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(pairs) => Some(pairs.as_slice()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(s) => s.parse::<i64>().ok(),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn to_json_string(&self) -> String {
        let mut out = String::with_capacity(128);
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Number(n) => out.push_str(n),
            Self::String(s) => write_json_str(out, s),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            Self::Object(pairs) => {
                out.push('{');
                for (i, (k, v)) in pairs.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_str(out, k);
                    out.push(':');
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use core::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parse a strict RFC 8259 JSON document.
pub fn parse_json(input: &str) -> Result<JsonValue, &'static str> {
    let mut p = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let val = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing characters after JSON value");
    }
    Ok(val)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, &'static str> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded");
        }
        self.skip_ws();
        match self.peek().ok_or("unexpected EOF in JSON")? {
            b'n' => {
                self.expect_literal(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.expect_literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("unexpected byte in JSON"),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), &'static str> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("invalid JSON literal")
        }
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"'");
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err("unescaped control character in JSON string");
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos).ok_or("unterminated escape")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err("unpaired high surrogate");
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate");
                            }
                            let combined =
                                0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(combined).ok_or("invalid unicode scalar")?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unpaired low surrogate");
                        } else {
                            let ch = char::from_u32(code as u32).ok_or("invalid unicode scalar")?;
                            out.push(ch);
                        }
                    }
                    _ => return Err("unknown JSON escape"),
                }
            } else {
                // Decode one UTF-8 char from `&self.bytes[self.pos..]`.
                let rest = core::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid UTF-8 in JSON string")?;
                let ch = rest.chars().next().ok_or("unexpected EOF")?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string")
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\uXXXX escape");
        }
        let mut v = 0u16;
        for &b in &self.bytes[self.pos..self.pos + 4] {
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err("invalid hex digit in \\uXXXX"),
            };
            v = (v << 4) | d;
        }
        self.pos += 4;
        Ok(v)
    }

    fn parse_number(&mut self) -> Result<JsonValue, &'static str> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number"),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid JSON fractional number");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid JSON exponent");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in number")?;
        Ok(JsonValue::Number(s.to_string()))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, &'static str> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err("expected ',' or ']' in JSON array"),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, &'static str> {
        self.pos += 1; // '{'
        let mut pairs = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(pairs));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' in JSON object");
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            pairs.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(pairs));
                }
                _ => return Err("expected ',' or '}' in JSON object"),
            }
        }
    }
}

// ===========================================================================
// MCP / JSON-RPC 2.0 Stdio Server (Newline + Content-Length Framing)
// ===========================================================================

/// Detected stdio wire framing for a JSON-RPC message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Newline,
    ContentLength,
}

/// Read one JSON-RPC message from `reader`, auto-detecting either newline-delimited JSON
/// or `Content-Length` framing. Returns `Ok(None)` cleanly on EOF.
pub fn read_rpc_frame<R: BufRead>(reader: &mut R) -> io::Result<Option<(Framing, String)>> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = read_bounded_line(reader, &mut line, MAX_RPC_FRAME_BYTES)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('{') {
            return Ok(Some((Framing::Newline, trimmed.to_string())));
        }

        // Otherwise parse `Content-Length` header block until empty line.
        let mut content_len: Option<usize> = parse_content_length_header(trimmed);
        loop {
            line.clear();
            let m = read_bounded_line(reader, &mut line, 4096)?;
            if m == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF inside Content-Length header block",
                ));
            }
            let h = line.trim();
            if h.is_empty() {
                break;
            }
            if let Some(len) = parse_content_length_header(h) {
                content_len = Some(len);
            }
        }

        let Some(len) = content_len else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing Content-Length header",
            ));
        };
        if len > MAX_RPC_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Content-Length exceeds MAX_RPC_FRAME_BYTES",
            ));
        }
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body)?;
        let text = String::from_utf8(body)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 JSON-RPC body"))?;
        return Ok(Some((Framing::ContentLength, text)));
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> io::Result<usize> {
    let mut buf = Vec::new();
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            break;
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if buf.len() + take > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "JSON-RPC line exceeds size cap",
                ));
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        }
        let len = avail.len();
        if buf.len() + len > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "JSON-RPC line exceeds size cap",
            ));
        }
        buf.extend_from_slice(avail);
        reader.consume(len);
    }
    let total = buf.len();
    let s = String::from_utf8(buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 JSON-RPC line"))?;
    out.push_str(&s);
    Ok(total)
}

fn parse_content_length_header(line: &str) -> Option<usize> {
    let (name, val) = line.split_once(':')?;
    if name.trim().eq_ignore_ascii_case("content-length") {
        val.trim().parse::<usize>().ok()
    } else {
        None
    }
}

/// Write one JSON-RPC response using `framing`.
pub fn write_rpc_frame<W: Write>(
    writer: &mut W,
    framing: Framing,
    payload: &str,
) -> io::Result<()> {
    match framing {
        Framing::Newline => {
            writer.write_all(payload.as_bytes())?;
            writer.write_all(b"\n")?;
        }
        Framing::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n", payload.len())?;
            writer.write_all(payload.as_bytes())?;
        }
    }
    writer.flush()
}

/// Single-tool MCP / JSON-RPC 2.0 server exposing `lyse(command | commands)`.
pub struct ShimServer {
    config: ShimConfig,
}

impl ShimServer {
    pub fn new(config: ShimConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &ShimConfig {
        &self.config
    }

    /// Serve JSON-RPC 2.0 requests from `reader` and write responses to `writer` until EOF.
    pub fn serve_stdio<R: BufRead, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
    ) -> io::Result<()> {
        while let Some((framing, raw)) = read_rpc_frame(&mut reader)? {
            if let Some(reply) = self.handle_raw_json(&raw) {
                write_rpc_frame(&mut writer, framing, &reply.to_json_string())?;
            }
        }
        Ok(())
    }

    /// Process one JSON-RPC message string. Returns `None` for notifications (no `id`).
    pub fn handle_raw_json(&self, raw: &str) -> Option<JsonValue> {
        let msg = match parse_json(raw) {
            Ok(v) => v,
            Err(_) => {
                return Some(jsonrpc_error(JsonValue::Null, -32700, "Parse error"));
            }
        };
        self.handle_message(&msg)
    }

    /// Process one parsed JSON-RPC 2.0 message object.
    pub fn handle_message(&self, msg: &JsonValue) -> Option<JsonValue> {
        if msg.as_object().is_none() {
            return Some(jsonrpc_error(JsonValue::Null, -32600, "Invalid Request"));
        }
        let id = msg.get("id").cloned();
        let is_notification = id.is_none();

        if msg.get("jsonrpc").and_then(JsonValue::as_str) != Some("2.0") {
            return if is_notification {
                None
            } else {
                Some(jsonrpc_error(
                    id.unwrap_or(JsonValue::Null),
                    -32600,
                    "Invalid Request: jsonrpc must be \"2.0\"",
                ))
            };
        }

        let Some(method) = msg.get("method").and_then(JsonValue::as_str) else {
            return if is_notification {
                None
            } else {
                Some(jsonrpc_error(
                    id.unwrap_or(JsonValue::Null),
                    -32600,
                    "Invalid Request: missing method",
                ))
            };
        };

        let params = msg.get("params");

        if is_notification {
            // Notifications (such as `notifications/initialized`, `notifications/cancelled`)
            // receive no JSON-RPC response.
            return None;
        }
        let req_id = id.unwrap_or(JsonValue::Null);

        match method {
            "initialize" => Some(self.handle_initialize(req_id, params)),
            "ping" => Some(jsonrpc_result(req_id, JsonValue::Object(Vec::new()))),
            "tools/list" => Some(self.handle_tools_list(req_id)),
            "tools/call" => Some(self.handle_tools_call(req_id, params)),
            _ => Some(jsonrpc_error(req_id, -32601, "Method not found")),
        }
    }

    fn handle_initialize(&self, id: JsonValue, params: Option<&JsonValue>) -> JsonValue {
        let proto = params
            .and_then(|p| p.get("protocolVersion"))
            .and_then(JsonValue::as_str)
            .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION);

        let result = JsonValue::Object(vec![
            (
                "protocolVersion".to_string(),
                JsonValue::String(proto.to_string()),
            ),
            (
                "capabilities".to_string(),
                JsonValue::Object(vec![("tools".to_string(), JsonValue::Object(Vec::new()))]),
            ),
            (
                "serverInfo".to_string(),
                JsonValue::Object(vec![
                    (
                        "name".to_string(),
                        JsonValue::String("lyse-shim".to_string()),
                    ),
                    (
                        "version".to_string(),
                        JsonValue::String(env!("CARGO_PKG_VERSION").to_string()),
                    ),
                ]),
            ),
        ]);
        jsonrpc_result(id, result)
    }

    fn handle_tools_list(&self, id: JsonValue) -> JsonValue {
        let tool = JsonValue::Object(vec![
            ("name".to_string(), JsonValue::String("lyse".to_string())),
            (
                "description".to_string(),
                JsonValue::String(TOOL_DESCRIPTION.to_string()),
            ),
            (
                "inputSchema".to_string(),
                JsonValue::Object(vec![
                    ("type".to_string(), JsonValue::String("object".to_string())),
                    (
                        "properties".to_string(),
                        JsonValue::Object(vec![
                            (
                                "command".to_string(),
                                JsonValue::Object(vec![
                                    ("type".to_string(), JsonValue::String("string".to_string())),
                                    (
                                        "description".to_string(),
                                        JsonValue::String("One lyse command.".to_string()),
                                    ),
                                ]),
                            ),
                            (
                                "commands".to_string(),
                                JsonValue::Object(vec![
                                    ("type".to_string(), JsonValue::String("array".to_string())),
                                    (
                                        "items".to_string(),
                                        JsonValue::Object(vec![(
                                            "type".to_string(),
                                            JsonValue::String("string".to_string()),
                                        )]),
                                    ),
                                    ("minItems".to_string(), JsonValue::int(1)),
                                    (
                                        "maxItems".to_string(),
                                        JsonValue::int(MAX_BATCH_COMMANDS as i64),
                                    ),
                                    (
                                        "description".to_string(),
                                        JsonValue::String(
                                            "Read-only commands run in order (not with command); one entry may be any verb."
                                                .to_string(),
                                        ),
                                    ),
                                ]),
                            ),
                        ]),
                    ),
                    ("additionalProperties".to_string(), JsonValue::Bool(false)),
                ]),
            ),
        ]);

        jsonrpc_result(
            id,
            JsonValue::Object(vec![("tools".to_string(), JsonValue::Array(vec![tool]))]),
        )
    }

    fn handle_tools_call(&self, id: JsonValue, params: Option<&JsonValue>) -> JsonValue {
        let Some(params) = params.filter(|p| p.as_object().is_some()) else {
            return jsonrpc_error(id, -32602, "Invalid params: expected object");
        };
        let Some(tool_name) = params.get("name").and_then(JsonValue::as_str) else {
            return jsonrpc_error(id, -32602, "Invalid params: missing tool name");
        };
        if tool_name != "lyse" {
            return jsonrpc_error(
                id,
                -32602,
                "Invalid params: unknown tool (only 'lyse' exists)",
            );
        }
        let Some(args) = params.get("arguments").and_then(JsonValue::as_object) else {
            return jsonrpc_error(id, -32602, "Invalid params: arguments must be an object");
        };
        if let Some((k, _)) = args.iter().find(|(k, _)| k != "command" && k != "commands") {
            let msg = format!(
                "Invalid params: unknown argument '{}' (allowed: 'command' or 'commands')",
                k.escape_debug()
            );
            return jsonrpc_error(id, -32602, &msg);
        }
        // `null`, a blank `command` and an empty `commands` count as absent, so a client
        // that fills both keys (the prompt names `command`, the schema also lists
        // `commands`) still runs instead of failing on its first call.
        let command = match params.get("arguments").and_then(|a| a.get("command")) {
            None | Some(JsonValue::Null) => None,
            Some(v) => match v.as_str() {
                Some(cmd) => Some(cmd).filter(|c| !c.trim().is_empty()),
                None => {
                    return jsonrpc_error(id, -32602, "Invalid params: 'command' must be a string");
                }
            },
        };
        let commands = match params.get("arguments").and_then(|a| a.get("commands")) {
            None | Some(JsonValue::Null) => None,
            Some(v) => {
                let strs: Option<Vec<&str>> = v
                    .as_array()
                    .and_then(|items| items.iter().map(JsonValue::as_str).collect());
                match strs {
                    Some(strs) => Some(strs).filter(|s| !s.is_empty()),
                    None => {
                        return jsonrpc_error(
                            id,
                            -32602,
                            "Invalid params: 'commands' must be an array of 1..=8 strings",
                        );
                    }
                }
            }
        };
        match (command, commands) {
            (Some(cmd), None) => self.call_single(id, cmd),
            (None, Some(batch)) if batch.len() <= MAX_BATCH_COMMANDS => self.call_batch(id, &batch),
            (None, Some(_)) => jsonrpc_error(
                id,
                -32602,
                "Invalid params: 'commands' must be an array of 1..=8 strings",
            ),
            (Some(cmd), Some(mut batch)) => {
                // Both given: `commands` already holding `command` means the same request
                // twice, so run `commands` once; otherwise `command` runs first.
                if !batch.iter().any(|c| c.trim() == cmd.trim()) {
                    batch.insert(0, cmd);
                }
                match batch.as_slice() {
                    [one] => self.call_single(id, one),
                    _ if batch.len() <= MAX_BATCH_COMMANDS => self.call_batch(id, &batch),
                    _ => {
                        let msg = format!(
                            "Invalid params: 'command' plus 'commands' gives {} entries; at most \
                             {MAX_BATCH_COMMANDS} per call",
                            batch.len()
                        );
                        jsonrpc_error(id, -32602, &msg)
                    }
                }
            }
            (None, None) => jsonrpc_error(
                id,
                -32602,
                "Invalid params: missing 'command' (non-empty string) or 'commands' (array of \
                 1..=8 strings)",
            ),
        }
    }

    fn call_single(&self, id: JsonValue, cmd_str: &str) -> JsonValue {
        let argv = match parse_lyse_command(cmd_str) {
            Ok(v) => v,
            Err(err) => return tool_call_response(id, &usage_error(err.to_string())),
        };
        let output = execute_or_internal_error(&self.config, &argv);
        tool_call_response(id, &output)
    }

    /// Validate every batch entry before running any of them, then run them in order.
    ///
    /// A single-entry batch whose verb is not read-only (`open`, `claim`, `check`, `run`,
    /// `calc`) runs exactly like `command`: same allowlist, same runner, same output shape.
    /// With 2+ entries, such verbs reject the whole batch so they never mix with others.
    fn call_batch(&self, id: JsonValue, commands: &[&str]) -> JsonValue {
        let mut argvs = Vec::with_capacity(commands.len());
        for (i, cmd) in commands.iter().enumerate() {
            let argv = match parse_lyse_command(cmd) {
                Ok(v) => v,
                Err(err) => {
                    return tool_call_response(id, &usage_error(format!("{err} (commands[{i}])")));
                }
            };
            if let Some(verb) = command_verb(&argv).filter(|v| !READ_ONLY_VERBS.contains(v)) {
                if commands.len() == 1 {
                    let output = execute_or_internal_error(&self.config, &argv);
                    return tool_call_response(id, &output);
                }
                return tool_call_response(
                    id,
                    &usage_error(format!(
                        "E_INVALID_REQUEST: commands[{i}] uses non-batch verb '{verb}'; a batch of \
                         2+ entries accepts only read-only verbs ({}). \
                         Run it alone: command: \"{verb} ...\"",
                        READ_ONLY_VERBS.join("|")
                    )),
                );
            }
            argvs.push(argv);
        }
        let (text, all_failed) = run_batch(&self.config, &argvs);
        text_response(id, text, all_failed)
    }
}

fn usage_error(stderr: String) -> ExecOutput {
    ExecOutput {
        exit_code: ExitCode::UsageError.as_i32(),
        stdout: String::new(),
        stderr,
        truncated: false,
        timed_out: false,
    }
}

fn execute_or_internal_error(config: &ShimConfig, argv: &[String]) -> ExecOutput {
    execute_lyse(config, argv).unwrap_or_else(|err| ExecOutput {
        exit_code: ExitCode::InternalError.as_i32(),
        stdout: String::new(),
        stderr: format!("E_INTERNAL: failed to spawn lyse binary: {}", err.kind()),
        truncated: false,
        timed_out: false,
    })
}

/// Run validated batch `argvs` sequentially and render them as `=== [i/N] <args> ===`
/// sections. Returns the text and whether every entry failed.
///
/// Bounds: the combined text never exceeds `config.max_output_bytes` (each entry gets the
/// unused remainder split evenly over the entries still to run, so short outputs donate
/// their slack to later ones), and the whole batch shares one `config.timeout` wall clock.
fn run_batch(config: &ShimConfig, argvs: &[Vec<String>]) -> (String, bool) {
    let cap = config.max_output_bytes.max(1);
    let deadline = Instant::now() + config.timeout;
    let total = argvs.len();
    let mut remaining = cap.saturating_sub(BATCH_SUMMARY_RESERVE);
    let mut text = String::new();
    let mut failed = 0usize;

    for (i, argv) in argvs.iter().enumerate() {
        let share = remaining / (total - i);
        let header = batch_header(i + 1, total, argv);
        let time_left = deadline.saturating_duration_since(Instant::now());
        let output = if time_left.is_zero() {
            ExecOutput {
                exit_code: ExitCode::Timeout.as_i32(),
                stdout: String::new(),
                stderr: "E_TIMEOUT: batch wall-clock budget exhausted; not run".to_string(),
                truncated: false,
                timed_out: false,
            }
        } else {
            let sub = ShimConfig {
                lyse_bin: config.lyse_bin.clone(),
                timeout: time_left,
                max_output_bytes: share.max(1),
            };
            execute_or_internal_error(&sub, argv)
        };
        if is_error_exit(output.exit_code) {
            failed += 1;
        }
        let overhead = header.len()
            + TRUNCATION_NOTE.len()
            + if output.timed_out {
                TIMEOUT_NOTE.len()
            } else {
                0
            }
            + exit_line(output.exit_code).len()
            + 1;
        let section = format!(
            "{header}{}\n",
            render_output(&output, share.saturating_sub(overhead))
        );
        remaining = remaining.saturating_sub(section.len());
        text.push_str(&section);
    }

    text.push_str(&format!(
        "# batch: {total} command(s), {} ok, {failed} failed",
        total - failed
    ));
    // Last-resort guard for caps too small to hold even the fixed per-entry overhead.
    if text.len() > cap {
        text.truncate(floor_char_boundary(&text, cap));
    }
    (text, failed == total)
}

/// `=== [i/N] <argv> ===\n` with control characters escaped and the argv bounded.
fn batch_header(n: usize, total: usize, argv: &[String]) -> String {
    let mut args = String::new();
    for (k, arg) in argv.iter().enumerate() {
        if k > 0 {
            args.push(' ');
        }
        args.extend(arg.chars().flat_map(char::escape_debug));
    }
    if args.len() > MAX_BATCH_HEADER_ARGS_BYTES {
        args.truncate(floor_char_boundary(&args, MAX_BATCH_HEADER_ARGS_BYTES - 3));
        args.push_str("...");
    }
    format!("=== [{n}/{total}] {args} ===\n")
}

fn floor_char_boundary(s: &str, max: usize) -> usize {
    if max >= s.len() {
        return s.len();
    }
    (0..=max)
        .rev()
        .find(|&i| s.is_char_boundary(i))
        .unwrap_or(0)
}

fn exit_line(code: i32) -> String {
    let exit_label = ExitCode::from_i32(code)
        .map(ExitCode::name)
        .unwrap_or("unknown");
    format!("# exit_code={code} ({exit_label})")
}

/// Render one invocation as stdout, stderr, notes and the `# exit_code=` line, cutting the
/// stdout+stderr body to at most `body_budget` bytes (with a truncation note when cut).
fn render_output(output: &ExecOutput, body_budget: usize) -> String {
    let mut body = String::new();
    for stream in [&output.stdout, &output.stderr] {
        if !stream.is_empty() {
            body.push_str(stream);
            if !body.ends_with('\n') {
                body.push('\n');
            }
        }
    }
    let mut truncated = output.truncated;
    if body.len() > body_budget {
        truncated = true;
        body.truncate(floor_char_boundary(&body, body_budget.saturating_sub(1)));
        if !body.is_empty() && !body.ends_with('\n') {
            body.push('\n');
        }
    }
    let mut text = body;
    if output.timed_out {
        text.push_str(TIMEOUT_NOTE);
    }
    if truncated {
        text.push_str(TRUNCATION_NOTE);
    }
    text.push_str(&exit_line(output.exit_code));
    text
}

fn tool_call_response(id: JsonValue, output: &ExecOutput) -> JsonValue {
    text_response(
        id,
        render_output(output, usize::MAX),
        is_error_exit(output.exit_code),
    )
}

fn text_response(id: JsonValue, text: String, is_error: bool) -> JsonValue {
    // Emit the output once in `content[0].text` and omit `structuredContent`:
    // MCP clients that prefer `structuredContent` on non-error calls would otherwise
    // hide `content[0].text` whenever status-only fields are placed there.
    let result = JsonValue::Object(vec![
        (
            "content".to_string(),
            JsonValue::Array(vec![JsonValue::Object(vec![
                ("type".to_string(), JsonValue::String("text".to_string())),
                ("text".to_string(), JsonValue::String(text)),
            ])]),
        ),
        ("isError".to_string(), JsonValue::Bool(is_error)),
    ]);
    jsonrpc_result(id, result)
}

/// `ExitCode::Miss` (3) means "queued; retry with --wait", not a failure.
fn is_error_exit(code: i32) -> bool {
    code != ExitCode::Success.as_i32() && code != ExitCode::Miss.as_i32()
}

fn jsonrpc_result(id: JsonValue, result: JsonValue) -> JsonValue {
    JsonValue::Object(vec![
        ("jsonrpc".to_string(), JsonValue::String("2.0".to_string())),
        ("id".to_string(), id),
        ("result".to_string(), result),
    ])
}

fn jsonrpc_error(id: JsonValue, code: i64, message: &str) -> JsonValue {
    JsonValue::Object(vec![
        ("jsonrpc".to_string(), JsonValue::String("2.0".to_string())),
        ("id".to_string(), id),
        (
            "error".to_string(),
            JsonValue::Object(vec![
                ("code".to_string(), JsonValue::int(code)),
                (
                    "message".to_string(),
                    JsonValue::String(message.to_string()),
                ),
            ]),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempScript {
        dir: PathBuf,
        bin: PathBuf,
    }

    impl TempScript {
        fn new(label: &str, body: &str) -> Self {
            let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("lyse-shim-test-{label}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let bin = dir.join("mock-lyse");
            fs::write(&bin, body).unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
            Self { dir, bin }
        }
    }

    impl Drop for TempScript {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn mcp_handshake_and_tools_list_exposes_exactly_one_lyse_tool() {
        let server = ShimServer::new(ShimConfig::default());

        // Test newline-delimited JSON-RPC framing.
        let reqs = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0.1"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":"list-1","method":"tools/list"}"#,
            "\n",
        );

        let mut out = Vec::new();
        server
            .serve_stdio(Cursor::new(reqs.as_bytes()), &mut out)
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        // 3 responses (notifications/initialized produces no response).
        assert_eq!(lines.len(), 3, "got: {lines:?}");

        let init = parse_json(lines[0]).unwrap();
        assert_eq!(init.get("id").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(
            init.get("result")
                .and_then(|r| r.get("protocolVersion"))
                .and_then(JsonValue::as_str),
            Some("2025-03-26")
        );
        assert_eq!(
            init.get("result")
                .and_then(|r| r.get("serverInfo"))
                .and_then(|s| s.get("name"))
                .and_then(JsonValue::as_str),
            Some("lyse-shim")
        );

        let ping = parse_json(lines[1]).unwrap();
        assert_eq!(ping.get("id").and_then(JsonValue::as_i64), Some(2));
        assert_eq!(ping.get("result"), Some(&JsonValue::Object(Vec::new())));

        let list = parse_json(lines[2]).unwrap();
        assert_eq!(list.get("id").and_then(JsonValue::as_str), Some("list-1"));
        let tools = list
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(tools.len(), 1, "must expose EXACTLY 1 tool");
        assert_eq!(
            tools[0].get("name").and_then(JsonValue::as_str),
            Some("lyse")
        );
        // Exactly one of `command` / `commands` is required; the shim enforces that itself
        // because top-level `oneOf` is not portable across MCP clients.
        let schema = tools[0].get("inputSchema").unwrap();
        assert_eq!(schema.get("required"), None);
        let props = schema.get("properties").unwrap();
        assert_eq!(
            props
                .get("command")
                .and_then(|c| c.get("type"))
                .and_then(JsonValue::as_str),
            Some("string")
        );
        let batch = props.get("commands").unwrap();
        assert_eq!(batch.get("type").and_then(JsonValue::as_str), Some("array"));
        assert_eq!(batch.get("minItems").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(batch.get("maxItems").and_then(JsonValue::as_i64), Some(8));
    }

    #[test]
    fn content_length_framing_roundtrips() {
        let server = ShimServer::new(ShimConfig::default());
        let body = r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#;
        let framed = format!(
            "Content-Length: {}\r\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n{}",
            body.len(),
            body
        );
        let mut out = Vec::new();
        server
            .serve_stdio(Cursor::new(framed.as_bytes()), &mut out)
            .unwrap();
        let mut reader = Cursor::new(out);
        let (framing, reply_str) = read_rpc_frame(&mut reader).unwrap().unwrap();
        assert_eq!(framing, Framing::ContentLength);
        let reply = parse_json(&reply_str).unwrap();
        assert_eq!(reply.get("id").and_then(JsonValue::as_i64), Some(7));
        let tools = reply
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(
            tools[0].get("name").and_then(JsonValue::as_str),
            Some("lyse")
        );
    }

    #[test]
    fn tokenizer_accepts_all_10_verbs_and_safe_quoting() {
        let valid = [
            (
                "open /tmp/sample.bin --wait --timeout 10",
                vec!["open", "/tmp/sample.bin", "--wait", "--timeout", "10"],
            ),
            ("status --verify", vec!["status", "--verify"]),
            (
                "--ws abcd1234 view 0x401000 --c --wait",
                vec!["--ws", "abcd1234", "view", "0x401000", "--c", "--wait"],
            ),
            (
                "lyse q 'SELECT count(*) FROM fn WHERE entry_va >= 0x401000'",
                vec!["q", "SELECT count(*) FROM fn WHERE entry_va >= 0x401000"],
            ),
            (
                "mem 0x402000 64 --ascii --max-bytes 128",
                vec!["mem", "0x402000", "64", "--ascii", "--max-bytes", "128"],
            ),
            (
                "mem 0x402000 64 --hex",
                vec!["mem", "0x402000", "64", "--hex"],
            ),
            (
                "mem 0x402100 1024 --u32",
                vec!["mem", "0x402100", "1024", "--u32"],
            ),
            (
                "mem 0x402100 0x400 --u32 --be",
                vec!["mem", "0x402100", "0x400", "--u32", "--be"],
            ),
            (
                "mem 0x404000 256 --u8",
                vec!["mem", "0x404000", "256", "--u8"],
            ),
            (
                "mem 0x404000 64 --u16",
                vec!["mem", "0x404000", "64", "--u16"],
            ),
            (
                "mem 0x404000 64 --u64 --be",
                vec!["mem", "0x404000", "64", "--u64", "--be"],
            ),
            (
                "claim sig 0x401000 'int foo(const char *s, size_t n)' --wait",
                vec![
                    "claim",
                    "sig",
                    "0x401000",
                    "int foo(const char *s, size_t n)",
                    "--wait",
                ],
            ),
            (
                "claim type 0x401000 'struct hdr { uint32_t a; };'",
                vec!["claim", "type", "0x401000", "struct hdr { uint32_t a; };"],
            ),
            (
                "claim transfer --from aaaa --to bbbb --dry-run",
                vec![
                    "claim",
                    "transfer",
                    "--from",
                    "aaaa",
                    "--to",
                    "bbbb",
                    "--dry-run",
                ],
            ),
            (
                "check 42 --mode equiv --wait",
                vec!["check", "42", "--mode", "equiv", "--wait"],
            ),
            (
                "run --bp 0x401000 --max-stops 4 --backend auto --wait",
                vec![
                    "run",
                    "--bp",
                    "0x401000",
                    "--max-stops",
                    "4",
                    "--backend",
                    "auto",
                    "--wait",
                ],
            ),
            (
                "open /tmp/sample.bin --preanalyze",
                vec!["open", "/tmp/sample.bin", "--preanalyze"],
            ),
            (
                "view 0x401000 --c --outline --no-wait",
                vec!["view", "0x401000", "--c", "--outline", "--no-wait"],
            ),
            (
                "view 0x401000 --c --t3 --timeout 240",
                vec!["view", "0x401000", "--c", "--t3", "--timeout", "240"],
            ),
            (
                "query paths --to memcpy --max-depth 6",
                vec!["query", "paths", "--to", "memcpy", "--max-depth", "6"],
            ),
            (
                "query consts 0x6a09e667",
                vec!["query", "consts", "0x6a09e667"],
            ),
            (
                "query 'expand 32-byte k'",
                vec!["query", "expand 32-byte k"],
            ),
            (
                "query suspicious --limit=10",
                vec!["query", "suspicious", "--limit=10"],
            ),
            (
                "query 'SELECT count(*) FROM fn' --header --hex",
                vec!["query", "SELECT count(*) FROM fn", "--header", "--hex"],
            ),
            (
                "diff 1a2b3c4d --fn 0x401000 --asm",
                vec!["diff", "1a2b3c4d", "--fn", "0x401000", "--asm"],
            ),
            (
                "--ws abcd diff 1a2b3c4d ef01 --c",
                vec!["--ws", "abcd", "diff", "1a2b3c4d", "ef01", "--c"],
            ),
            (
                "claim impl 0x401000 'int f(int x) { return x; }' --check equiv --no-wait",
                vec![
                    "claim",
                    "impl",
                    "0x401000",
                    "int f(int x) { return x; }",
                    "--check",
                    "equiv",
                    "--no-wait",
                ],
            ),
            (
                "check 42 --mode bytes --no-wait",
                vec!["check", "42", "--mode", "bytes", "--no-wait"],
            ),
            (
                "claim note 0x401000 --tag crypto \"AES key schedule\"",
                vec![
                    "claim",
                    "note",
                    "0x401000",
                    "--tag",
                    "crypto",
                    "AES key schedule",
                ],
            ),
        ];
        for (cmd, expected) in valid {
            let got = parse_lyse_command(cmd).unwrap_or_else(|e| panic!("{cmd}: {e}"));
            let exp: Vec<String> = expected.into_iter().map(str::to_string).collect();
            assert_eq!(got, exp, "command: {cmd}");
        }
    }

    #[test]
    fn tokenizer_rejects_shell_injection_disallowed_verbs_and_disallowed_flags() {
        let shell_injections = [
            "status; id",
            "status | cat /etc/passwd",
            "status && rm -rf /",
            "status || echo pwn",
            "status & bg",
            "view $(id)",
            "view `id`",
            "view \"$(id)\"",
            "view \"`id`\"",
            "view '`id`'",
            "view '$(id)'",
            "status > /tmp/out",
            "status < /etc/passwd",
            "status\nid",
            "status\rid",
            "status\0id",
            "view 'unclosed quote",
            "view \"unclosed double",
            "view \\n",
        ];
        for bad in shell_injections {
            assert!(
                parse_lyse_command(bad).is_err(),
                "shell injection must be rejected: {bad:?}"
            );
        }

        let disallowed_verbs = [
            "",
            "   ",
            "lyse",
            "sh -c id",
            "bash",
            "rm -rf /tmp/x",
            "cat /etc/passwd",
            "lyse-trust confirm 1",
            "exec status",
            "unknown_verb",
        ];
        for bad in disallowed_verbs {
            assert!(
                parse_lyse_command(bad).is_err(),
                "disallowed verb must be rejected: {bad:?}"
            );
        }

        let disallowed_flags = [
            "status --exec /bin/sh",
            "view 0x401000 --shell",
            "q --unknown",
            "open /tmp/x -c",
            "--evil status",
            "--ws not-hex status",
            "status --",
            "claim --ws",
            // New flags stay scoped to the verbs that parse them.
            "diff aaaa --t3",
            "diff aaaa --fn",
            "query paths --wait",
            "query paths --to",
            "q paths --to memcpy",
            "status --no-wait",
            "mem 0x401000 16 --outline",
            "run --preanalyze",
            "open /tmp/x --no-wait",
            "check 1 --outline",
        ];
        for bad in disallowed_flags {
            assert!(
                parse_lyse_command(bad).is_err(),
                "disallowed flag must be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn mock_binary_execution_returns_bounded_output_and_exit_code() {
        let script = TempScript::new("echo-args", "#!/bin/sh\necho \"argc=$# args=$*\"\nexit 3\n");
        let server = ShimServer::new(ShimConfig {
            lyse_bin: script.bin.clone(),
            timeout: Duration::from_secs(5),
            max_output_bytes: 1024,
        });

        let call = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"lyse","arguments":{"command":"view 0x401000 --c"}}}"#;
        let reply = server.handle_raw_json(call).unwrap();
        let res = reply.get("result").unwrap();
        // Exit 3 (miss: queued, retry with --wait) is not an error.
        assert_eq!(res.get("isError").and_then(JsonValue::as_bool), Some(false));
        // Output lives solely in `content[0].text` (no `structuredContent` duplication or shadowing).
        assert_eq!(res.get("structuredContent"), None);
        assert_eq!(
            content_text(&reply),
            "argc=3 args=view 0x401000 --c\n# exit_code=3 (miss)"
        );

        // Verify output truncation cap works on noisy subprocesses.
        let noisy = TempScript::new(
            "noisy",
            "#!/bin/sh\nawk 'BEGIN { for (i=0; i<200; i++) printf \"AAAAAAAAAA\" }'\n",
        );
        let capped_server = ShimServer::new(ShimConfig {
            lyse_bin: noisy.bin.clone(),
            timeout: Duration::from_secs(5),
            max_output_bytes: 64,
        });
        let cap_call = r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"lyse","arguments":{"command":"status"}}}"#;
        let cap_reply = capped_server.handle_raw_json(cap_call).unwrap();
        let cap_res = cap_reply.get("result").unwrap();
        assert_eq!(
            cap_res.get("isError").and_then(JsonValue::as_bool),
            Some(false)
        );
        assert_eq!(cap_res.get("structuredContent"), None);
        let cap_text = content_text(&cap_reply);
        assert!(cap_text.starts_with(&format!(
            "{}\n# lyse-shim: output truncated",
            "A".repeat(64)
        )));
        assert!(cap_text.ends_with("# exit_code=0 (success)"));

        // Verify wall-clock timeout kills runaway subprocess and returns exit code 8 (Timeout).
        let slow = TempScript::new("slow", "#!/bin/sh\nexec sleep 5\n");
        let fast_timeout_server = ShimServer::new(ShimConfig {
            lyse_bin: slow.bin.clone(),
            timeout: Duration::from_millis(80),
            max_output_bytes: 1024,
        });
        let timeout_reply = fast_timeout_server.handle_raw_json(cap_call).unwrap();
        let to_res = timeout_reply.get("result").unwrap();
        assert_eq!(
            to_res.get("isError").and_then(JsonValue::as_bool),
            Some(true)
        );
        let to_text = content_text(&timeout_reply);
        assert!(to_text.contains("E_TIMEOUT"));
        assert!(to_text.ends_with(&format!(
            "# exit_code={} (timeout)",
            ExitCode::Timeout.as_i32()
        )));

        // Verify rejected tool call (shell injection) never spawns the binary and returns isError=true.
        let bad_call = r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"lyse","arguments":{"command":"status; rm -rf /"}}}"#;
        let bad_reply = server.handle_raw_json(bad_call).unwrap();
        let bad_res = bad_reply.get("result").unwrap();
        assert_eq!(
            bad_res.get("isError").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert!(content_text(&bad_reply).ends_with(&format!(
            "# exit_code={} (usage_error)",
            ExitCode::UsageError.as_i32()
        )));

        // Unknown tool name is rejected with JSON-RPC -32602.
        let wrong_tool = r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"bash","arguments":{"command":"status"}}}"#;
        let wrong_reply = server.handle_raw_json(wrong_tool).unwrap();
        assert_eq!(
            wrong_reply
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_i64),
            Some(-32602)
        );
    }

    fn content_text(reply: &JsonValue) -> String {
        reply
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(JsonValue::as_array)
            .and_then(|c| c.first())
            .and_then(|c| c.get("text"))
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_string()
    }

    #[test]
    fn real_failures_stay_errors_and_success_is_not() {
        let cases = [
            (0, false),
            (3, false),
            (1, true),
            (2, true),
            (4, true),
            (6, true),
            (10, true),
        ];
        for (code, expect) in cases {
            assert_eq!(is_error_exit(code), expect, "exit {code}");
        }
    }

    #[test]
    fn tokenizer_accepts_wave2_flags() {
        let valid = [
            "view 0x401000 0x402000 4198400 --c --asm --wait --lines 201:400",
            "view 0x401000 --c --no-ctx --deref-strings",
            "view 0x401000 --ctx --lines=1:200",
            "view idx/strings.tsv --match 'http://' --referenced --deref --lines 1:50",
            "view idx/functions.tsv --match crypt --deref-syms --app-only --sort centrality",
            "q 'SELECT entry_va FROM fn' --header --hex",
            "claim impl 0x401000 --src f.c --domain u64,ptr_const:0..64 --stub 'malloc:1:hash' --check equiv",
            "claim impl 0x401000 --file - --stub 0x401000:2:const=0 --wait",
            "check j-01KBW2H4R0B9D5MPJTB9D5MPJT --mode equiv --wait",
            "view --help",
            "claim -h",
            "--help",
        ];
        for cmd in valid {
            parse_lyse_command(cmd).unwrap_or_else(|e| panic!("{cmd}: {e}"));
        }
        // Flags stay scoped to their verb.
        for bad in [
            "status --match x",
            "q --lines 1:2",
            "mem 0x1 --deref",
            "claim name 0x1 x --sort va",
            "view 0x1 --domain u64",
            "--help status --evil",
        ] {
            assert!(parse_lyse_command(bad).is_err(), "must reject: {bad}");
        }
    }

    #[test]
    fn tokenizer_allows_newlines_only_inside_quotes() {
        let src = "claim impl 0x401000 'int f(int x) {\n\treturn x + 1;\n}' --wait";
        let argv = parse_lyse_command(src).unwrap();
        assert_eq!(argv[3], "int f(int x) {\n\treturn x + 1;\n}");
        let dq = parse_lyse_command("claim note 0x1 \"line one\nline two\"").unwrap();
        assert_eq!(dq[3], "line one\nline two");

        for bad in [
            "status\nid",
            "view 0x1\n--c",
            "claim impl 0x1 'a' \n; id",
            "claim impl 0x1 'ok\n' ; id",
            "claim impl 0x1 'ok\n' | cat",
            "claim impl 0x1 'ok\n' && id",
            "claim impl 0x1 'x\n`id`'",
            "claim impl 0x1 \"x\n$(id)\"",
            "claim impl 0x1 'x\r'",
        ] {
            assert!(parse_lyse_command(bad).is_err(), "must reject: {bad:?}");
        }
    }

    #[test]
    fn argument_cap_is_256() {
        let ok = format!("view {}", vec!["0x401000"; MAX_COMMAND_ARGS - 1].join(" "));
        assert!(parse_lyse_command(&ok).is_ok());
        let too_many = format!("view {}", vec!["0x401000"; MAX_COMMAND_ARGS].join(" "));
        assert_eq!(
            parse_lyse_command(&too_many),
            Err(ParseCommandError::TooManyArgs)
        );
    }

    #[test]
    fn view_accepts_wave2_flags_and_targetless_selections() {
        let ok = [
            ("view --all --c", vec!["view", "--all", "--c"]),
            (
                "view --match foo --c --wait",
                vec!["view", "--match", "foo", "--c", "--wait"],
            ),
            (
                "view 0x401000 --depth 2 --c --rodata --deref-syms",
                vec![
                    "view",
                    "0x401000",
                    "--depth",
                    "2",
                    "--c",
                    "--rodata",
                    "--deref-syms",
                ],
            ),
            (
                "view 0x401000 --depth=1 --asm",
                vec!["view", "0x401000", "--depth=1", "--asm"],
            ),
            (
                "lyse view --all --c --wait --rodata",
                vec!["view", "--all", "--c", "--wait", "--rodata"],
            ),
        ];
        for (cmd, want) in ok {
            assert_eq!(parse_lyse_command(cmd).unwrap(), want, "{cmd}");
        }
        assert_eq!(
            parse_lyse_command("view 0x401000 --depth"),
            Err(ParseCommandError::MissingFlagValue("--depth".to_string()))
        );
        // `--all`/`--rodata` take no value and `--depth` is view-only.
        assert_eq!(
            parse_lyse_command("view --all=1"),
            Err(ParseCommandError::DisallowedFlag("--all=1".to_string()))
        );
        assert_eq!(
            parse_lyse_command("q 'SELECT 1' --depth 2"),
            Err(ParseCommandError::DisallowedFlag("--depth".to_string()))
        );
        assert_eq!(
            parse_lyse_command("view 0x401000 --depth 3 --c --rodata").unwrap(),
            vec!["view", "0x401000", "--depth", "3", "--c", "--rodata"]
        );
        // `mem` width flags take no value and belong to `mem` only.
        assert_eq!(
            parse_lyse_command("mem 0x402100 1024 --u32=1"),
            Err(ParseCommandError::DisallowedFlag("--u32=1".to_string()))
        );
        for flag in ["--u8", "--u32", "--be", "--hex"] {
            assert_eq!(
                parse_lyse_command(&format!("view 0x401000 {flag}")),
                Err(ParseCommandError::DisallowedFlag(flag.to_string())),
                "{flag}"
            );
        }
        assert_eq!(
            parse_lyse_command("status --all"),
            Err(ParseCommandError::DisallowedFlag("--all".to_string()))
        );
    }

    #[test]
    fn tools_list_stays_compact() {
        let server = ShimServer::new(ShimConfig::default());
        let reply = server
            .handle_raw_json(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .unwrap();
        let tools = reply.get("result").unwrap().to_json_string();
        assert!(
            TOOL_DESCRIPTION.len() <= 850,
            "TOOL_DESCRIPTION is {} bytes",
            TOOL_DESCRIPTION.len()
        );
        // Keep headroom under the hard limit for future verbs.
        assert!(
            TOOL_DESCRIPTION.len() <= 820,
            "TOOL_DESCRIPTION is {} bytes",
            TOOL_DESCRIPTION.len()
        );
        assert!(
            tools.len() <= 1200,
            "tools/list result is {} bytes",
            tools.len()
        );
        for needle in [
            "--no-wait",
            "--lines",
            "idx/strings.tsv --match",
            "view idx/functions.tsv|",
            "view --match <name>|--all --c",
            "--depth 2 --rodata --deref-syms",
            "--outline",
            "--t3",
            "query paths --to",
            "|consts <hex|0xIMM|text>",
            "|suspicious",
            "diff [<ws_old>]",
            "sibling_ws",
            "--preanalyze",
            "--check equiv",
            "mem 0xVA <len> --u8|--u32|--u64|--ascii",
            "dossier 0xVA|--audit|--diff <ws>",
            "`command`",
            "commands: [...]",
            "algo/vuln tags",
            "calc 'void calc(){out_hex(p,n);out_u64(v);}'",
            "calc 'void calc(){out_hex(p,n);out_u64(v);}' [--ascii];",
            "Redacted: sym@/str@, fn.name=sub_<va>.",
            "--data 0xVA:BYTES[:u8|u32|u64]",
            "dat_<va>",
            "solve 0xVA [--summary|--in buf0:16 --ascii]",
        ] {
            assert!(
                TOOL_DESCRIPTION.contains(needle),
                "description lacks {needle}"
            );
        }
        // Recommended order: dossier, then decompiled C, then assembly.
        let pos = |n: &str| TOOL_DESCRIPTION.find(n).unwrap();
        assert!(pos("dossier 0xVA") < pos("view 0xVA --c"));
        assert!(pos("view 0xVA --c") < pos("--asm"));
        // The first `calc '...'` is the compilable tip `scripts/surface-check.py` runs.
        let tip = TOOL_DESCRIPTION.split_once("calc '").unwrap().1;
        assert!(tip.starts_with("void calc(){out_hex(p,n);out_u64(v);}'"));
        assert!(TOOL_DESCRIPTION.is_ascii());
        assert_eq!(DEFAULT_TIMEOUT, Duration::from_secs(180));
        // The description lists exactly the allowed verbs.
        let listed = TOOL_DESCRIPTION
            .split_once('(')
            .and_then(|(_, rest)| rest.split_once(')'))
            .map(|(verbs, _)| verbs)
            .unwrap();
        assert_eq!(listed, ALLOWED_VERBS.join(" "));
    }

    #[test]
    fn calc_accepts_one_inline_source_and_only_help_flags() {
        assert_eq!(
            parse_lyse_command("calc 'void calc(void){out_u64(42);}'").unwrap(),
            vec!["calc", "void calc(void){out_u64(42);}"]
        );
        assert_eq!(
            parse_lyse_command("lyse --ws abcd calc 'void calc(void){out_u64(1+2);}'").unwrap(),
            vec!["--ws", "abcd", "calc", "void calc(void){out_u64(1+2);}"]
        );
        // Multi-line sources with tabs, strings, escapes and operators, as for `claim impl`.
        let src = "#include <stdint.h>\nstatic const uint8_t k[] = {1, 2, 3};\n\
                   void calc(void) {\n\tuint64_t v = !0 ? (k[0] << 3) | 1 : ~0u;\n\
                   \tout_hex(k, sizeof k);\n\tout_u64(v * 2 % 7);\n\tputs(\"a\\n\");\n}\n";
        let argv = parse_lyse_command(&format!("calc '{src}'")).unwrap();
        assert_eq!(argv, vec!["calc", src]);
        for help in ["calc --help", "calc -h", "lyse calc -h"] {
            assert!(parse_lyse_command(help).is_ok(), "{help}");
        }

        for (bad, want) in [
            (
                "calc --src -",
                ParseCommandError::DisallowedFlag("--src".to_string()),
            ),
            (
                "calc --src=-",
                ParseCommandError::DisallowedFlag("--src=-".to_string()),
            ),
            (
                "calc --src /tmp/x.c",
                ParseCommandError::DisallowedFlag("--src".to_string()),
            ),
            (
                "calc --bogus",
                ParseCommandError::DisallowedFlag("--bogus".to_string()),
            ),
            (
                "calc 'void calc(void){}' --wait",
                ParseCommandError::DisallowedFlag("--wait".to_string()),
            ),
            ("calc -", ParseCommandError::DisallowedFlag("-".to_string())),
            (
                "calc 'void calc(void){}' extra",
                ParseCommandError::ExtraArgument("calc", "extra".to_string()),
            ),
            (
                "calc void calc(void){}",
                ParseCommandError::ShellMetacharacter('('),
            ),
            (
                "calc 'void calc(void){}' ; id",
                ParseCommandError::ShellMetacharacter(';'),
            ),
            (
                "calc 'void calc(void){out_u64($(id));}'",
                ParseCommandError::ShellMetacharacter('$'),
            ),
            (
                "calc 'void calc(void){}\r'",
                ParseCommandError::ControlCharacter,
            ),
        ] {
            assert_eq!(parse_lyse_command(bad), Err(want), "{bad}");
        }
        let msg = parse_lyse_command("calc 'a' 'b'").unwrap_err().to_string();
        assert!(msg.starts_with("E_INVALID_REQUEST:"), "{msg}");
        assert!(msg.contains("'b'") && msg.contains("'calc'"), "{msg}");
    }

    #[test]
    fn calc_accepts_multi_kib_inline_sources() {
        // A realistic ~4-8 KiB C17 table-driven snippet, newline-separated.
        let mut src = String::from("#include <stdint.h>\nstatic const uint32_t t[] = {\n");
        let mut n = 0u32;
        while src.len() < 7 * 1024 {
            src.push_str(&format!("\t0x{:08x}u, 0x{:08x}u,\n", n, n ^ 0xedb8_8320));
            n += 1;
        }
        src.push_str(
            "};\nvoid calc(void) {\n\tuint64_t acc = 0;\n\
             \tfor (unsigned i = 0; i < sizeof t / sizeof t[0]; i++) acc ^= t[i];\n\
             \tout_hex(t, 16);\n\tout_u64(acc);\n}\n",
        );
        assert!((4 * 1024..=8 * 1024).contains(&src.len()), "{}", src.len());

        let argv = parse_lyse_command(&format!("calc '{src}'")).unwrap();
        assert_eq!(argv.len(), 2);
        assert_eq!(argv[1], src);

        // End to end over MCP: the source reaches `lyse` as one argv entry, byte for byte.
        let script = TempScript::new("calc-big", RECORDING_MOCK);
        let server = server_for(&script, 4096);
        let reply = call_args(
            &server,
            vec![("command", JsonValue::String(format!("calc '{src}'")))],
        );
        assert_eq!(is_error(&reply), Some(false), "{reply:?}");
        assert_eq!(ran_log(&script), format!("calc {src}\n"));
    }

    #[test]
    fn calc_and_claim_accept_repeatable_data_specs_as_flag_values() {
        let src = "void calc(void){out_u64(mix[0]);}";
        let cmd = format!("calc --data 0x402000:256:u8 --data mix=0x402100:1024:u32 '{src}'");
        let want = vec![
            "calc",
            "--data",
            "0x402000:256:u8",
            "--data",
            "mix=0x402100:1024:u32",
            src,
        ];
        assert_eq!(parse_lyse_command(&cmd).unwrap(), want);
        // `--data=<spec>` follows the `--flag=value` convention of every value flag.
        assert_eq!(
            parse_lyse_command(&format!("lyse --ws abcd calc --data=0X402000:64 '{src}'")).unwrap(),
            vec!["--ws", "abcd", "calc", "--data=0X402000:64", src]
        );
        // `--data` values are not positionals: the source may come before or after them.
        assert_eq!(
            parse_lyse_command(&format!("calc '{src}' --data 0x1:16:u64be")).unwrap(),
            vec!["calc", src, "--data", "0x1:16:u64be"]
        );
        let claim =
            "claim impl 0x401000 --data 0x402000:256:u8 'uint64_t f(uint64_t a){return a;}'";
        assert_eq!(
            parse_lyse_command(claim).unwrap(),
            vec![
                "claim",
                "impl",
                "0x401000",
                "--data",
                "0x402000:256:u8",
                "uint64_t f(uint64_t a){return a;}"
            ]
        );
        let ok_specs = [
            "0x1:1",
            "0xffffffffffffffff:16384",
            "_=0x1:16",
            "abcdefghijklmnopqrstuvwxyz_01234=0x1:16",
            "t=0xdeadBEEF:8:u16le",
        ]
        .map(String::from)
        .into_iter()
        .chain(DATA_TYPES.iter().map(|t| format!("k_{t}=0x1:8:{t}")));
        for ok in ok_specs {
            for verb in ["calc", "claim impl 0x401000"] {
                let cmd = format!("{verb} --data {ok} 'x'");
                assert!(parse_lyse_command(&cmd).is_ok(), "{cmd}");
            }
        }

        // End to end over MCP: each spec reaches `lyse` as its own argv entry, byte for byte.
        let script = TempScript::new(
            "calc-data",
            "#!/bin/sh\nprintf '[%s]\\n' \"$@\" >> \"$(dirname \"$0\")/ran\"\n",
        );
        let server = server_for(&script, 4096);
        let reply = call_args(&server, vec![("command", JsonValue::String(cmd))]);
        assert_eq!(is_error(&reply), Some(false), "{reply:?}");
        let logged: String = want.iter().map(|a| format!("[{a}]\n")).collect();
        assert_eq!(ran_log(&script), logged);
        // `calc` stays out of multi-entry batches, `--data` or not.
        let reply = call_batch_json(&server, &["status", "calc --data 0x1:16 'x'"]);
        assert_eq!(is_error(&reply), Some(true), "{reply:?}");
        assert_eq!(ran_log(&script), logged, "nothing else may run");
    }

    #[test]
    fn data_specs_are_validated_strictly() {
        // Compared by flag only: the expected-grammar text is checked once below.
        let bad_value = |flag: &str| ParseCommandError::InvalidFlagValue(flag.to_string(), "");
        let same_kind = |got: &ParseCommandError, want: &ParseCommandError| match (got, want) {
            (
                ParseCommandError::InvalidFlagValue(a, _),
                ParseCommandError::InvalidFlagValue(b, _),
            ) => a == b,
            _ => got == want,
        };
        let cases = [
            ("calc --data /etc/passwd 'x'", bad_value("--data")),
            ("calc --data 0x1:0 'x'", bad_value("--data")),
            ("calc --data 0x1:99999 'x'", bad_value("--data")),
            ("calc --data 0x1:16385 'x'", bad_value("--data")),
            ("calc --data 0x1:016384 'x'", bad_value("--data")),
            ("calc --data 0x1:16:f32 'x'", bad_value("--data")),
            ("calc --data 0x1:16:U8 'x'", bad_value("--data")),
            ("calc --data 0x1:16:u8le 'x'", bad_value("--data")),
            ("calc --data 0x1:16:u8: 'x'", bad_value("--data")),
            ("calc --data 0x1:16:u8:x 'x'", bad_value("--data")),
            ("calc --data 1bad=0x1:16 'x'", bad_value("--data")),
            ("calc --data =0x1:16 'x'", bad_value("--data")),
            ("calc --data a=b=0x1:16 'x'", bad_value("--data")),
            ("calc --data a-b=0x1:16 'x'", bad_value("--data")),
            (
                "calc --data abcdefghijklmnopqrstuvwxyz_012345=0x1:16 'x'",
                bad_value("--data"),
            ),
            ("calc --data '0x1:16;id' 'x'", bad_value("--data")),
            ("calc --data '0x1:16 x' 'x'", bad_value("--data")),
            ("calc --data ' 0x1:16' 'x'", bad_value("--data")),
            ("calc --data '0x1:16\n' 'x'", bad_value("--data")),
            ("calc --data 0x1/2:16 'x'", bad_value("--data")),
            ("calc --data ../0x1:16 'x'", bad_value("--data")),
            ("calc --data 0x1 'x'", bad_value("--data")),
            ("calc --data 0x1: 'x'", bad_value("--data")),
            ("calc --data :16 'x'", bad_value("--data")),
            ("calc --data 0x:16 'x'", bad_value("--data")),
            ("calc --data 402000:16 'x'", bad_value("--data")),
            (
                "calc --data 0x10000000000000000:16 'x'",
                bad_value("--data"),
            ),
            ("calc --data 0xg:16 'x'", bad_value("--data")),
            ("calc --data 0x1:+16 'x'", bad_value("--data")),
            ("calc --data 0x1:0x10 'x'", bad_value("--data")),
            ("calc --data -x 'x'", bad_value("--data")),
            ("calc --data=/etc/passwd 'x'", bad_value("--data")),
            (
                "claim impl 0x401000 --data /etc/passwd 'x'",
                bad_value("--data"),
            ),
            (
                "claim impl 0x401000 --data 0x1:99999 'x'",
                bad_value("--data"),
            ),
            (
                "calc --data 0x1:16;id",
                ParseCommandError::ShellMetacharacter(';'),
            ),
            (
                "calc --data 0x1:16 'x' | id",
                ParseCommandError::ShellMetacharacter('|'),
            ),
            (
                "calc --data '$(id)' 'x'",
                ParseCommandError::ShellMetacharacter('$'),
            ),
            (
                "calc --data",
                ParseCommandError::MissingFlagValue("--data".to_string()),
            ),
            (
                "calc 'x' --data",
                ParseCommandError::MissingFlagValue("--data".to_string()),
            ),
            (
                "calc --data= 'x'",
                ParseCommandError::MissingFlagValue("--data".to_string()),
            ),
            (
                "calc --data 0x1:16 0x2:16 'x'",
                ParseCommandError::ExtraArgument("calc", "x".to_string()),
            ),
            (
                "view 0x401000 --data 0x1:16",
                ParseCommandError::DisallowedFlag("--data".to_string()),
            ),
            (
                "status --data 0x1:16",
                ParseCommandError::DisallowedFlag("--data".to_string()),
            ),
            (
                "status --data=0x1:16",
                ParseCommandError::DisallowedFlag("--data=0x1:16".to_string()),
            ),
            (
                "mem 0x1 16 --data 0x1:16",
                ParseCommandError::DisallowedFlag("--data".to_string()),
            ),
            (
                "--data 0x1:16 calc 'x'",
                ParseCommandError::DisallowedFlag("--data".to_string()),
            ),
        ];
        for (cmd, want) in cases {
            let got = parse_lyse_command(cmd).expect_err(cmd);
            assert!(same_kind(&got, &want), "{cmd}: got {got:?}, want {want:?}");
        }
        // A clear usage error naming the grammar.
        let msg = parse_lyse_command("calc --data 0x1:16:f32 'x'")
            .unwrap_err()
            .to_string();
        assert!(
            msg.starts_with("E_INVALID_REQUEST: invalid value for '--data'")
                && msg.contains("[NAME=]0xVA:LEN[:TYPE]")
                && msg.contains("LEN a byte count 1..=16384")
                && msg.contains("u64be"),
            "{msg}"
        );
    }

    #[test]
    fn disallowed_verb_error_lists_all_allowed_verbs() {
        let err = parse_lyse_command("lyse-trust confirm 1").unwrap_err();
        let msg = err.to_string();
        for verb in ALLOWED_VERBS {
            assert!(msg.contains(verb), "{msg} lacks {verb}");
        }
    }

    #[test]
    fn dossier_verb_and_flags_are_allowlisted() {
        let ok = [
            (
                "dossier 0x401000 --depth 2",
                vec!["dossier", "0x401000", "--depth", "2"],
            ),
            ("dossier --audit", vec!["dossier", "--audit"]),
            (
                "dossier --diff abcd1234",
                vec!["dossier", "--diff", "abcd1234"],
            ),
            (
                "--ws abcd dossier 0x401000 --depth=0 --lines 1:40",
                vec![
                    "--ws",
                    "abcd",
                    "dossier",
                    "0x401000",
                    "--depth=0",
                    "--lines",
                    "1:40",
                ],
            ),
            (
                "lyse dossier 0x401000 --depth 3 --lines=5: --ws=ef01",
                vec![
                    "dossier",
                    "0x401000",
                    "--depth",
                    "3",
                    "--lines=5:",
                    "--ws=ef01",
                ],
            ),
            (
                "dossier 0x401000 --lines 7",
                vec!["dossier", "0x401000", "--lines", "7"],
            ),
            ("dossier --help", vec!["dossier", "--help"]),
            ("dossier -h", vec!["dossier", "-h"]),
        ];
        for (cmd, want) in ok {
            assert_eq!(
                parse_lyse_command(cmd).unwrap_or_else(|e| panic!("{cmd}: {e}")),
                want,
                "{cmd}"
            );
        }

        let bad_value = |err: &ParseCommandError, flag: &str| matches!(err, ParseCommandError::InvalidFlagValue(f, _) if f == flag);
        for cmd in [
            "dossier --depth 4",
            "dossier 0x401000 --depth=4",
            "dossier --depth x",
            "dossier --depth -1",
            "dossier --depth +2",
            "dossier --depth ' 2'",
            "dossier --depth 99999999999999999999999",
            "view 0x401000 --depth 4 --c",
            "view 0x401000 --depth=x",
        ] {
            let err = parse_lyse_command(cmd).unwrap_err();
            assert!(bad_value(&err, "--depth"), "{cmd}: {err}");
        }
        for cmd in [
            "dossier 0x1 --lines 0:5",
            "dossier 0x1 --lines 9:3",
            "dossier 0x1 --lines a:b",
            "dossier 0x1 --lines :5",
            "dossier 0x1 --lines 1:2:3",
        ] {
            let err = parse_lyse_command(cmd).unwrap_err();
            assert!(bad_value(&err, "--lines"), "{cmd}: {err}");
        }
        for cmd in ["dossier --diff not-hex", "dossier --diff=zz"] {
            let err = parse_lyse_command(cmd).unwrap_err();
            assert!(bad_value(&err, "--diff"), "{cmd}: {err}");
        }
        for (cmd, flag) in [
            ("dossier --bogus", "--bogus"),
            ("dossier 0x1 --c", "--c"),
            ("dossier --audit=1", "--audit=1"),
            ("dossier 0x1 --wait", "--wait"),
            ("dossier 0x1 --match foo", "--match"),
            ("status --audit", "--audit"),
            ("view 0x1 --diff abcd", "--diff"),
        ] {
            assert_eq!(
                parse_lyse_command(cmd),
                Err(ParseCommandError::DisallowedFlag(flag.to_string())),
                "{cmd}"
            );
        }
        for (cmd, flag) in [("dossier --depth", "--depth"), ("dossier --diff", "--diff")] {
            assert_eq!(
                parse_lyse_command(cmd),
                Err(ParseCommandError::MissingFlagValue(flag.to_string())),
                "{cmd}"
            );
        }
        assert!(parse_lyse_command("dossier 0x1; id").is_err());
    }

    fn call_batch_json(server: &ShimServer, commands: &[&str]) -> JsonValue {
        let items = commands
            .iter()
            .map(|c| JsonValue::String((*c).to_string()))
            .collect();
        call_args(server, vec![("commands", JsonValue::Array(items))])
    }

    fn call_args(server: &ShimServer, args: Vec<(&str, JsonValue)>) -> JsonValue {
        let req = JsonValue::Object(vec![
            ("jsonrpc".to_string(), JsonValue::String("2.0".to_string())),
            ("id".to_string(), JsonValue::int(1)),
            (
                "method".to_string(),
                JsonValue::String("tools/call".to_string()),
            ),
            (
                "params".to_string(),
                JsonValue::Object(vec![
                    ("name".to_string(), JsonValue::String("lyse".to_string())),
                    (
                        "arguments".to_string(),
                        JsonValue::Object(
                            args.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
                        ),
                    ),
                ]),
            ),
        ]);
        server.handle_message(&req).unwrap()
    }

    fn is_error(reply: &JsonValue) -> Option<bool> {
        reply
            .get("result")
            .and_then(|r| r.get("isError"))
            .and_then(JsonValue::as_bool)
    }

    fn rpc_error_code(reply: &JsonValue) -> Option<i64> {
        reply
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64)
    }

    fn server_for(script: &TempScript, max_output_bytes: usize) -> ShimServer {
        ShimServer::new(ShimConfig {
            lyse_bin: script.bin.clone(),
            timeout: Duration::from_secs(5),
            max_output_bytes,
        })
    }

    /// Mock that logs every invocation next to itself, so tests can prove nothing ran.
    const RECORDING_MOCK: &str =
        "#!/bin/sh\necho \"$*\" >> \"$(dirname \"$0\")/ran\"\necho \"out:$*\"\n";

    fn ran_log(script: &TempScript) -> String {
        fs::read_to_string(script.dir.join("ran")).unwrap_or_default()
    }

    #[test]
    fn batch_runs_up_to_8_read_only_commands_in_order() {
        let script = TempScript::new("batch-ok", RECORDING_MOCK);
        let server = server_for(&script, DEFAULT_MAX_OUTPUT_BYTES);
        let cmds = [
            "status",
            "view 0x401000 --c --depth 2",
            "q 'SELECT count(*) FROM fn'",
            "query consts 0x6a09e667",
            "mem 0x402000 64 --u32",
            "--ws abcd diff 1a2b3c4d --fn 0x401000",
            "dossier 0x401000 --depth 1",
            "lyse dossier --audit",
        ];
        let reply = call_batch_json(&server, &cmds);
        assert_eq!(is_error(&reply), Some(false));
        let text = content_text(&reply);
        assert!(text.len() <= DEFAULT_MAX_OUTPUT_BYTES);
        let want = [
            ("status", "status"),
            ("view 0x401000 --c --depth 2", "view 0x401000 --c --depth 2"),
            ("q SELECT count(*) FROM fn", "q SELECT count(*) FROM fn"),
            ("query consts 0x6a09e667", "query consts 0x6a09e667"),
            ("mem 0x402000 64 --u32", "mem 0x402000 64 --u32"),
            (
                "--ws abcd diff 1a2b3c4d --fn 0x401000",
                "--ws abcd diff 1a2b3c4d --fn 0x401000",
            ),
            ("dossier 0x401000 --depth 1", "dossier 0x401000 --depth 1"),
            ("dossier --audit", "dossier --audit"),
        ];
        let mut expected = String::new();
        for (i, (header, args)) in want.iter().enumerate() {
            expected.push_str(&format!(
                "=== [{}/8] {header} ===\nout:{args}\n# exit_code=0 (success)\n",
                i + 1
            ));
        }
        expected.push_str("# batch: 8 command(s), 8 ok, 0 failed");
        assert_eq!(text, expected);
        // Sequential, in order, one process per entry.
        let ran: Vec<String> = ran_log(&script).lines().map(str::to_string).collect();
        assert_eq!(ran, want.map(|(_, args)| args.to_string()));

        // A single-entry batch works too.
        let one = call_batch_json(&server, &["status"]);
        assert_eq!(is_error(&one), Some(false));
        assert!(content_text(&one).starts_with("=== [1/1] status ===\nout:status\n"));
    }

    #[test]
    fn solve_and_eval_are_allowlisted_with_their_flags() {
        let ok = [
            ("solve 0x401000", vec!["solve", "0x401000"]),
            (
                "solve 0x401000 --summary",
                vec!["solve", "0x401000", "--summary"],
            ),
            (
                "solve 0x401000 --in buf0:16 --in arg1:u64:3 --in arg2:hex:00ff --out buf1:dead --ascii --timeout-ms 60000 --max-steps 9",
                vec![
                    "solve",
                    "0x401000",
                    "--in",
                    "buf0:16",
                    "--in",
                    "arg1:u64:3",
                    "--in",
                    "arg2:hex:00ff",
                    "--out",
                    "buf1:dead",
                    "--ascii",
                    "--timeout-ms",
                    "60000",
                    "--max-steps",
                    "9",
                ],
            ),
            (
                "solve 0x401000 --ret 1",
                vec!["solve", "0x401000", "--ret", "1"],
            ),
            (
                "solve 0x401000 --ret-ne=0",
                vec!["solve", "0x401000", "--ret-ne=0"],
            ),
            (
                "eval 0x401000 --in buf:00ff --in buf:zero:16 --in u64:7 --tap 0x401020:0:16 --capture 0x404000:64 --max-insns 1000 --ascii",
                vec![
                    "eval",
                    "0x401000",
                    "--in",
                    "buf:00ff",
                    "--in",
                    "buf:zero:16",
                    "--in",
                    "u64:7",
                    "--tap",
                    "0x401020:0:16",
                    "--capture",
                    "0x404000:64",
                    "--max-insns",
                    "1000",
                    "--ascii",
                ],
            ),
            ("eval 0x401000 --probe", vec!["eval", "0x401000", "--probe"]),
        ];
        for (cmd, want) in ok {
            assert_eq!(parse_lyse_command(cmd).unwrap(), want, "{cmd}");
        }
        for (cmd, err) in [
            (
                "solve 0x401000 --probe",
                ParseCommandError::DisallowedFlag("--probe".to_string()),
            ),
            (
                "eval 0x401000 --summary",
                ParseCommandError::DisallowedFlag("--summary".to_string()),
            ),
            (
                "solve 0x401000 --data 0x1:16",
                ParseCommandError::DisallowedFlag("--data".to_string()),
            ),
            (
                "solve 0x401000 0x402000",
                ParseCommandError::ExtraArgument("solve", "0x402000".to_string()),
            ),
            (
                "eval 0x401000 extra",
                ParseCommandError::ExtraArgument("eval", "extra".to_string()),
            ),
        ] {
            assert_eq!(parse_lyse_command(cmd).unwrap_err(), err, "{cmd}");
        }
        assert!(
            ParseCommandError::ExtraArgument("solve", "x".to_string())
                .to_string()
                .contains("pass one function 0xVA")
        );
        assert_eq!(ALLOWED_VERBS.len(), 14);
        assert!(READ_ONLY_VERBS.contains(&"solve"));
        assert!(!READ_ONLY_VERBS.contains(&"eval"));
    }

    #[test]
    fn solve_batches_with_read_only_verbs_while_eval_runs_alone() {
        let script = TempScript::new("batch-solve", RECORDING_MOCK);
        let server = server_for(&script, DEFAULT_MAX_OUTPUT_BYTES);
        let reply = call_batch_json(
            &server,
            &[
                "dossier 0x401000",
                "solve 0x401000 --summary",
                "solve 0x401000 --in buf0:16 --ascii",
            ],
        );
        assert_eq!(is_error(&reply), Some(false), "{reply:?}");
        assert_eq!(
            ran_log(&script),
            "dossier 0x401000\nsolve 0x401000 --summary\nsolve 0x401000 --in buf0:16 --ascii\n"
        );

        // `eval` runs target code (emulated): never inside a 2+ entry batch.
        let reply = call_batch_json(&server, &["solve 0x401000", "eval 0x401000"]);
        assert_eq!(is_error(&reply), Some(true), "{reply:?}");
        let text = content_text(&reply);
        assert!(text.contains("non-batch verb 'eval'"), "{text}");
        assert!(
            text.contains("(status|view|q|query|mem|diff|dossier|solve)"),
            "{text}"
        );
        // Alone it runs, as `command` or as the only `commands` entry.
        let one = call_batch_json(&server, &["eval 0x401000 --probe"]);
        assert_eq!(is_error(&one), Some(false), "{one:?}");
        assert!(ran_log(&script).ends_with("eval 0x401000 --probe\n"));
    }

    #[test]
    fn batch_output_stays_inside_byte_cap() {
        let noisy = TempScript::new(
            "batch-noisy",
            "#!/bin/sh\nawk 'BEGIN { for (i=0; i<500; i++) printf \"AAAAAAAAAA\" }'\necho tail >&2\n",
        );
        let small = TempScript::new("batch-small", "#!/bin/sh\necho short\n");
        for cap in [1024usize, 2048, 4096] {
            let server = server_for(&noisy, cap);
            let reply = call_batch_json(&server, &["status", "view 0x1 --c", "dossier --audit"]);
            assert_eq!(is_error(&reply), Some(false));
            let text = content_text(&reply);
            assert!(text.len() <= cap, "cap {cap}: {} bytes", text.len());
            for n in 1..=3 {
                assert!(text.contains(&format!("=== [{n}/3] ")), "cap {cap}: {text}");
            }
            assert_eq!(text.matches(TRUNCATION_NOTE).count(), 3, "{text}");
            assert_eq!(text.matches("# exit_code=0 (success)\n").count(), 3);
            assert!(text.ends_with("# batch: 3 command(s), 3 ok, 0 failed"));
            // Most of the cap goes to command output, not overhead.
            assert!(text.matches('A').count() > cap / 2, "cap {cap}: {text}");
        }

        // Unused budget of a short entry carries over to the next one.
        let server = server_for(&small, 1024);
        let reply = call_batch_json(&server, &["status", "status"]);
        let text = content_text(&reply);
        assert!(!text.contains(TRUNCATION_NOTE), "{text}");
        assert!(text.len() <= 1024);

        // A huge argument is shortened in the header and control characters are escaped.
        let long_sql = format!("q 'SELECT\n{}'", "x".repeat(4000));
        let reply = call_batch_json(&server, &[&long_sql]);
        let text = content_text(&reply);
        let header = text.lines().next().unwrap();
        assert!(header.starts_with("=== [1/1] q SELECT\\nxxx"), "{header}");
        assert!(header.ends_with("... ==="), "{header}");
        assert!(header.len() <= MAX_BATCH_HEADER_ARGS_BYTES + 20);
    }

    #[test]
    fn batch_reports_failures_per_entry_and_errors_only_when_all_fail() {
        let script = TempScript::new(
            "batch-mixed",
            "#!/bin/sh\ncase \"$1\" in\n  status) echo fine; exit 0 ;;\n  view) echo queued; exit 3 ;;\n  *) echo \"E_UNSUPPORTED: $2\" >&2; exit 4 ;;\nesac\n",
        );
        let server = server_for(&script, 4096);
        let mixed = call_batch_json(&server, &["status", "view 0x1 --c", "dossier 0xdead"]);
        // Some entries succeeded: the batch is not an error, failures are shown inline.
        assert_eq!(is_error(&mixed), Some(false));
        let text = content_text(&mixed);
        assert_eq!(
            text,
            "=== [1/3] status ===\nfine\n# exit_code=0 (success)\n\
             === [2/3] view 0x1 --c ===\nqueued\n# exit_code=3 (miss)\n\
             === [3/3] dossier 0xdead ===\nE_UNSUPPORTED: 0xdead\n# exit_code=4 (unsupported)\n\
             # batch: 3 command(s), 2 ok, 1 failed"
        );

        let all_bad = call_batch_json(&server, &["dossier 0x1", "mem 0x2 4 --u8"]);
        assert_eq!(is_error(&all_bad), Some(true));
        let text = content_text(&all_bad);
        assert!(text.contains("E_UNSUPPORTED: 0x1\n"));
        assert!(text.ends_with("# batch: 2 command(s), 0 ok, 2 failed"));

        // A binary that cannot be spawned fails every entry.
        let missing = ShimServer::new(ShimConfig {
            lyse_bin: script.dir.join("does-not-exist"),
            timeout: Duration::from_secs(5),
            max_output_bytes: 4096,
        });
        let reply = call_batch_json(&missing, &["status", "view 0x1"]);
        assert_eq!(is_error(&reply), Some(true));
        assert_eq!(
            content_text(&reply)
                .matches("E_INTERNAL: failed to spawn")
                .count(),
            2
        );
    }

    #[test]
    fn batch_shares_one_wall_clock_budget() {
        let slow = TempScript::new("batch-slow", "#!/bin/sh\nexec sleep 5\n");
        let server = ShimServer::new(ShimConfig {
            lyse_bin: slow.bin.clone(),
            timeout: Duration::from_millis(150),
            max_output_bytes: 4096,
        });
        let started = Instant::now();
        let reply = call_batch_json(&server, &["status", "status", "status"]);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(is_error(&reply), Some(true));
        let text = content_text(&reply);
        assert!(text.contains(TIMEOUT_NOTE), "{text}");
        assert_eq!(
            text.matches("budget exhausted; not run").count(),
            2,
            "{text}"
        );
        assert!(text.ends_with("# batch: 3 command(s), 0 ok, 3 failed"));
    }

    #[test]
    fn batch_rejects_bad_shapes_mutating_verbs_and_injection_before_running_anything() {
        let script = TempScript::new("batch-reject", RECORDING_MOCK);
        let server = server_for(&script, 4096);
        let s = |v: &str| JsonValue::String(v.to_string());

        // Shape errors are JSON-RPC invalid params.
        let nine: Vec<&str> = vec!["status"; MAX_BATCH_COMMANDS + 1];
        for reply in [
            call_batch_json(&server, &[]),
            call_batch_json(&server, &nine),
            call_args(&server, vec![]),
            call_args(&server, vec![("commands", s("status"))]),
            call_args(
                &server,
                vec![(
                    "commands",
                    JsonValue::Array(vec![s("status"), JsonValue::int(1)]),
                )],
            ),
            call_args(&server, vec![("commands", JsonValue::Null)]),
            call_args(
                &server,
                vec![("command", JsonValue::Array(vec![s("status")]))],
            ),
            call_args(&server, vec![("cmd", s("status"))]),
        ] {
            assert_eq!(rpc_error_code(&reply), Some(-32602), "{reply:?}");
        }

        // Any mutating or code-executing verb anywhere in a 2+ entry batch rejects the
        // whole batch, with a one-line hint to run that verb alone.
        for (batch, verb) in [
            (vec!["claim name 0x401000 foo", "status"], "claim"),
            (
                vec!["status", "check 42 --mode equiv", "view 0x1 --c"],
                "check",
            ),
            (vec!["status", "view 0x1", "open /tmp/x.bin"], "open"),
            (vec!["open /tmp/x.bin --preanalyze", "status"], "open"),
            (vec!["status", "run --bp 0x401000"], "run"),
            (vec!["status", "--ws abcd claim note 0x1 hi"], "claim"),
            (
                vec!["status", "calc 'void calc(void){out_u64(42);}'"],
                "calc",
            ),
            (vec!["calc --help", "claim --help"], "calc"),
            (vec!["solve 0x401000", "eval 0x401000 --probe"], "eval"),
        ] {
            let reply = call_batch_json(&server, &batch);
            assert_eq!(is_error(&reply), Some(true), "{batch:?}");
            let text = content_text(&reply);
            assert!(text.contains(&format!("non-batch verb '{verb}'")), "{text}");
            assert!(text.contains("a batch of 2+ entries"), "{text}");
            assert!(
                text.contains(&format!("Run it alone: command: \"{verb} ...\"")),
                "{text}"
            );
            let (msg, exit) = text.split_once('\n').unwrap();
            assert!(!msg.contains('\n'), "hint stays on one line: {text}");
            assert_eq!(exit, "# exit_code=2 (usage_error)", "{text}");
        }

        // Shell injection or an invalid entry anywhere rejects the whole batch.
        for batch in [
            vec!["status", "status; id"],
            vec!["view $(id)", "status"],
            vec!["status", "view `id`"],
            vec!["status", "status | cat /etc/passwd"],
            vec!["status", "status > /tmp/out"],
            vec!["status", "status\nid"],
            vec!["status", "sh -c id"],
            vec!["status", "dossier --depth 4"],
            vec!["status", ""],
        ] {
            let reply = call_batch_json(&server, &batch);
            assert_eq!(is_error(&reply), Some(true), "{batch:?}");
            let text = content_text(&reply);
            assert!(text.starts_with("E_"), "{text}");
            assert!(
                text.contains("(commands[1])") || text.contains("(commands[0])"),
                "{text}"
            );
        }

        assert_eq!(
            ran_log(&script),
            "",
            "no batch entry may run after a rejection"
        );

        // Mutating verbs still work one at a time via `command`.
        let single = call_args(&server, vec![("command", s("claim name 0x401000 foo"))]);
        assert_eq!(is_error(&single), Some(false));
        assert_eq!(ran_log(&script), "claim name 0x401000 foo\n");
    }

    #[test]
    fn single_entry_batch_accepts_any_allowed_verb_like_command() {
        let script = TempScript::new("batch-one", RECORDING_MOCK);
        let server = server_for(&script, 4096);
        let s = |v: &str| JsonValue::String(v.to_string());
        let calc = "calc --data 0x402000:16:u32 'void calc(void){out_hex(dat_402000, 16);}'";
        let calc_argv = "calc --data 0x402000:16:u32 void calc(void){out_hex(dat_402000, 16);}";
        let cases = [
            (
                "open /tmp/x.bin --preanalyze",
                "open /tmp/x.bin --preanalyze",
            ),
            (
                "lyse open /tmp/v2 --wait --timeout 10",
                "open /tmp/v2 --wait --timeout 10",
            ),
            (calc, calc_argv),
            ("calc --help", "calc --help"),
            ("claim name 0x401000 foo", "claim name 0x401000 foo"),
            ("check 42 --mode equiv", "check 42 --mode equiv"),
            ("run --bp 0x401000", "run --bp 0x401000"),
        ];
        let mut want_log = String::new();
        for (cmd, argv) in cases {
            // Same output as `command`: no `=== [1/1] ===` batch framing.
            let batch = call_batch_json(&server, &[cmd]);
            let single = call_args(&server, vec![("command", s(cmd))]);
            assert_eq!(is_error(&batch), Some(false), "{cmd}: {batch:?}");
            assert_eq!(batch, single, "{cmd}");
            assert_eq!(
                content_text(&batch),
                format!("out:{argv}\n# exit_code=0 (success)")
            );
            want_log.push_str(&format!("{argv}\n{argv}\n"));
            assert_eq!(ran_log(&script), want_log, "{cmd}");
        }

        // The single-command allowlist still applies to every flag and value.
        for (cmd, bad) in [
            ("open /tmp/x -c", "-c"),
            ("open /tmp/x --no-wait", "--no-wait"),
            ("open /tmp/x --mode equiv", "--mode"),
            ("calc --src - 'x'", "--src"),
            ("calc --no-wait 'x'", "--no-wait"),
            ("calc --data 0x1:16:f32 'x'", "--data"),
            ("calc --data 0x1:0 'x'", "--data"),
            ("calc --data /etc/passwd 'x'", "--data"),
        ] {
            let batch = call_batch_json(&server, &[cmd]);
            assert_eq!(is_error(&batch), Some(true), "{cmd}: {batch:?}");
            let text = content_text(&batch);
            assert!(text.starts_with("E_INVALID_REQUEST"), "{cmd}: {text}");
            assert!(text.contains(bad), "{cmd}: {text}");
            assert!(text.contains("(commands[0])"), "{cmd}: {text}");
            assert!(text.ends_with("# exit_code=2 (usage_error)"), "{text}");
            let single = content_text(&call_args(&server, vec![("command", s(cmd))]));
            assert!(
                text.starts_with(&format!("{} (commands[0])", single.lines().next().unwrap())),
                "{cmd}: batch {text:?} vs command {single:?}"
            );
        }
        for cmd in ["open /tmp/x; id", "calc $(id)", "sh -c id", "open `id`"] {
            let batch = call_batch_json(&server, &[cmd]);
            assert_eq!(is_error(&batch), Some(true), "{cmd}");
            assert!(content_text(&batch).starts_with("E_"), "{cmd}");
        }
        assert_eq!(ran_log(&script), want_log, "rejected entries never run");

        // A single read-only entry keeps the batch framing.
        let one = call_batch_json(&server, &["status"]);
        assert!(content_text(&one).starts_with("=== [1/1] status ===\nout:status\n"));
    }

    #[test]
    fn both_command_keys_merge_dedup_and_treat_empty_as_absent() {
        let script = TempScript::new("dual-key", RECORDING_MOCK);
        let server = server_for(&script, DEFAULT_MAX_OUTPUT_BYTES);
        let s = |v: &str| JsonValue::String(v.to_string());
        let arr = |v: &[&str]| JsonValue::Array(v.iter().map(|c| s(c)).collect());
        let both = |cmd: JsonValue, cmds: JsonValue| {
            call_args(&server, vec![("command", cmd), ("commands", cmds)])
        };
        let take_log = || {
            let log = ran_log(&script);
            let _ = fs::remove_file(script.dir.join("ran"));
            log
        };
        let single = |cmd: &str| format!("out:{cmd}\n# exit_code=0 (success)");

        // An empty or null second key is ignored: the other one runs exactly as if alone.
        for cmds in [arr(&[]), JsonValue::Null] {
            let reply = both(s("status"), cmds);
            assert_eq!(is_error(&reply), Some(false), "{reply:?}");
            assert_eq!(content_text(&reply), single("status"));
            assert_eq!(take_log(), "status\n");
        }
        let batch = ["status", "view 0x401000 --c"];
        let alone = call_batch_json(&server, &batch);
        assert_eq!(take_log(), "status\nview 0x401000 --c\n");
        for cmd in [s(""), s("  \n"), JsonValue::Null] {
            assert_eq!(both(cmd, arr(&batch)), alone);
            assert_eq!(take_log(), "status\nview 0x401000 --c\n");
        }
        let reply = both(JsonValue::Null, arr(&["status"]));
        assert!(content_text(&reply).starts_with("=== [1/1] status ===\n"));
        assert_eq!(take_log(), "status\n");

        // The same command in both keys runs once, as a plain `command`.
        for (cmd, cmds) in [("status", "status"), (" status ", "status\t")] {
            let reply = both(s(cmd), arr(&[cmds]));
            assert_eq!(content_text(&reply), single("status"), "{cmd:?}");
            assert_eq!(take_log(), "status\n");
        }
        let claim = "claim name 0x401000 foo";
        for cmds in [arr(&[claim]), arr(&[])] {
            let reply = both(s(claim), cmds);
            assert_eq!(content_text(&reply), single(claim));
            assert_eq!(take_log(), format!("{claim}\n"));
        }

        // `commands` already holding `command` runs `commands` once, in its order.
        for cmd in ["status", "view 0x401000 --c ", " view 0x401000 --c"] {
            let reply = both(s(cmd), arr(&batch));
            assert_eq!(reply, alone, "{cmd:?}");
            assert_eq!(take_log(), "status\nview 0x401000 --c\n");
        }

        // A distinct `command` runs first, then `commands`.
        let reply = both(s("dossier 0x401000"), arr(&batch));
        assert_eq!(is_error(&reply), Some(false), "{reply:?}");
        let text = content_text(&reply);
        assert!(
            text.starts_with("=== [1/3] dossier 0x401000 ===\n"),
            "{text}"
        );
        assert!(
            text.ends_with("# batch: 3 command(s), 3 ok, 0 failed"),
            "{text}"
        );
        assert_eq!(take_log(), "dossier 0x401000\nstatus\nview 0x401000 --c\n");
        let eight = vec!["view 0x401000"; MAX_BATCH_COMMANDS - 1];
        let reply = both(s("status"), arr(&eight));
        assert!(content_text(&reply).ends_with("# batch: 8 command(s), 8 ok, 0 failed"));
        assert_eq!(take_log().lines().count(), MAX_BATCH_COMMANDS);

        // The merged list keeps every batch rule; nothing runs when it is rejected.
        let reply = both(s("status"), arr(&["view 0x401000"; MAX_BATCH_COMMANDS]));
        assert_eq!(rpc_error_code(&reply), Some(-32602), "{reply:?}");
        let msg = reply.get("error").and_then(|e| e.get("message")).unwrap();
        assert!(
            msg.as_str().unwrap().contains("gives 9 entries; at most 8"),
            "{msg:?}"
        );
        for (cmd, cmds, verb) in [
            (claim, vec!["status"], "claim"),
            ("status", vec![claim], "claim"),
            (
                "status",
                vec!["calc 'void calc(void){out_u64(1);}'"],
                "calc",
            ),
            ("open /tmp/x.bin", vec!["status", "view 0x1"], "open"),
        ] {
            let reply = both(s(cmd), arr(&cmds));
            assert_eq!(is_error(&reply), Some(true), "{cmd} + {cmds:?}");
            let text = content_text(&reply);
            assert!(text.contains(&format!("non-batch verb '{verb}'")), "{text}");
        }
        let reply = both(s("status"), arr(&["status; id", "view 0x1"]));
        assert!(content_text(&reply).starts_with("E_"), "{reply:?}");

        // Wrong JSON types are invalid params even when the other key is usable.
        for (cmd, cmds) in [
            (JsonValue::int(1), arr(&["status"])),
            (arr(&["status"]), arr(&["status"])),
            (JsonValue::Bool(true), arr(&[])),
            (s("status"), s("status")),
            (
                s("status"),
                JsonValue::Array(vec![s("status"), JsonValue::int(1)]),
            ),
            (s("status"), JsonValue::Object(Vec::new())),
            (s(""), JsonValue::int(0)),
            // Both keys empty or null is the same as passing neither.
            (s(""), arr(&[])),
            (JsonValue::Null, JsonValue::Null),
            (s("   "), JsonValue::Null),
        ] {
            let reply = both(cmd.clone(), cmds.clone());
            assert_eq!(rpc_error_code(&reply), Some(-32602), "{cmd:?} + {cmds:?}");
        }
        for args in [vec![("command", s(""))], vec![("commands", arr(&[]))]] {
            assert_eq!(rpc_error_code(&call_args(&server, args)), Some(-32602));
        }
        assert_eq!(take_log(), "", "no rejected call may run anything");
    }
}
