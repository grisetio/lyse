#![forbid(unsafe_code)]

//! `lyse claim <kind> <va> <value> ...`, `lyse claim --retract <claim_id>`, and
//! `lyse claim transfer --from <slice> [--to <slice>] [--dry-run]`
//! (§3.4, §4.3, §4.4, INV-CLM-1, INV-ID-4).

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use lexopt::prelude::*;
use lyse_proto::attest::CheckMode;
use lyse_proto::claim::{
    ClaimKind, ClaimValue, ImplClaimValue, MAX_IMPL_SOURCE_BYTES, NoteClaimValue, NoteTag,
    claim_idempotency_key, parse_and_validate_const,
};
use lyse_proto::exit_code::ExitCode;
use lyse_proto::id::{BinarySha256, FnId, JobState, SliceId};
use lyse_proto::wire::{
    DaemonRequest, DaemonResponse, TransferClaimsDaemonResponse, TransferClaimsResponse,
};

use crate::cmds::check::run_check_for_claim;
use crate::cmds::claim_spec;
use crate::cmds::data_bind;
use crate::cmds::{
    CHECK_DEFAULT_WAIT_SECS, WaitMode, flag_value, parse_claim_id_u64, parse_timeout_secs,
    parse_u64_any, print_verb_help,
};
use crate::daemon::{send_request, send_transfer_claims, wait_for_job};
use crate::db::{WorkspaceSnapshot, load_app_fn_hashes, open_immutable_ro};
use crate::env::LyseEnv;
use crate::error::CliError;

/// One-line recovery example for a malformed `claim impl` (missing source, bad `--data`).
const IMPL_HINT: &str =
    "# hint: lyse claim impl 0xVA 'uint64_t f(...){...}' [--data 0xVA:LEN[:u32]] --check equiv";

/// Flag summary printed after a parse error (one line).
const FLAGS_HINT: &str = "<name|sig|type|const|impl|note> <0xVA> <value> [--src <path|->] [--domain <spec>] [--stub <spec>] [--data [name=]0xVA:LEN[:u32|...]] [--check bytes|equiv] [--tag <t>] [--wait|--no-wait] [--timeout <s>] | --retract <id> | transfer --from <ws>";

pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<ExitCode, CliError> {
    let mut retract_id: Option<u64> = None;
    let mut from_slice: Option<String> = None;
    let mut to_slice: Option<String> = None;
    let mut dry_run = false;
    let mut propose_human = false;
    let mut base_rev: u64 = 0;
    let mut base_rev_set = false;
    let mut note_tag: Option<NoteTag> = None;
    let mut impl_file: Option<PathBuf> = None;
    let mut domain_spec: Option<String> = None;
    let mut stub_specs: Vec<String> = Vec::new();
    let mut data_specs: Vec<String> = Vec::new();
    let mut check_mode: Option<CheckMode> = None;
    let mut wait = WaitMode::Default;
    let mut timeout_secs: Option<u32> = None;
    let mut positional: Vec<String> = Vec::new();

    while let Some(arg) = parser
        .next()
        .map_err(|e| crate::cmds::parse_err("claim", e, FLAGS_HINT))?
    {
        match arg {
            Long("ws") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                *ws_flag = Some(v);
            }
            Long("retract") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                retract_id = Some(parse_claim_id_u64(&v)?);
            }
            Long("from") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                from_slice = Some(v);
            }
            Long("to") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                to_slice = Some(v);
            }
            Long("dry-run") => dry_run = true,
            Long("propose-human") => propose_human = true,
            Long("base-rev") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                base_rev = v.parse::<u64>().map_err(|_| {
                    CliError::usage(format!("E_INVALID_REQUEST: invalid --base-rev '{v}'"))
                })?;
                base_rev_set = true;
            }
            Long("tag") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                note_tag = Some(parse_note_tag(&v)?);
            }
            Long("file") | Long("src") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                if impl_file.is_some() {
                    return Err(CliError::usage(
                        "E_INVALID_REQUEST: give the impl source once (--file or --src)",
                    ));
                }
                impl_file = Some(PathBuf::from(v));
            }
            Long("domain") => domain_spec = Some(flag_value(parser)?),
            Long("stub") => stub_specs.push(flag_value(parser)?),
            Long("data") => data_specs.push(flag_value(parser)?),
            Long("check") => {
                let v = flag_value(parser)?;
                check_mode = Some(v.parse::<CheckMode>().map_err(|_| {
                    CliError::usage(format!(
                        "E_INVALID_REQUEST: invalid --check '{v}' (expected 'bytes' or 'equiv')"
                    ))
                })?);
            }
            Short('h') | Long("help") => return print_verb_help(USAGE),
            Long("wait") => wait.set(true)?,
            Long("no-wait") => wait.set(false)?,
            Long("timeout") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                timeout_secs = Some(parse_timeout_secs(&v)?);
            }
            Value(val) => {
                let s = val
                    .into_string()
                    .map_err(|_| CliError::usage("E_INVALID_REQUEST: non-UTF-8 claim argument"))?;
                positional.push(s);
            }
            _ => return Err(crate::cmds::unexpected_arg("claim", arg, FLAGS_HINT)),
        }
    }

    let env = LyseEnv::from_process(ws_flag.clone());

    // Transfer path: `lyse claim transfer --from <slice> [--to <slice>] [--dry-run]` (§4.3)
    if positional.first().map(String::as_str) == Some("transfer") {
        if positional.len() != 1 {
            return Err(CliError::usage(
                "E_INVALID_REQUEST: usage: lyse claim transfer --from <slice_sha256> [--to <slice_sha256>] [--dry-run]",
            ));
        }
        if retract_id.is_some()
            || propose_human
            || base_rev_set
            || note_tag.is_some()
            || impl_file.is_some()
            || domain_spec.is_some()
            || !stub_specs.is_empty()
            || !data_specs.is_empty()
            || check_mode.is_some()
            || wait != WaitMode::Default
            || timeout_secs.is_some()
        {
            return Err(CliError::usage(
                "E_INVALID_REQUEST: incompatible flags for `lyse claim transfer`",
            ));
        }
        let Some(from_prefix) = from_slice else {
            return Err(CliError::usage(
                "E_INVALID_REQUEST: `lyse claim transfer` requires --from <slice_sha256>",
            ));
        };
        let src_env = LyseEnv {
            ws_override: Some(from_prefix),
            ..env.clone()
        };
        let (src_slice, src_dir) = src_env.resolve_workspace()?;
        let (dst_slice, dst_dir) = if let Some(to_prefix) = to_slice {
            let dst_env = LyseEnv {
                ws_override: Some(to_prefix),
                ..env.clone()
            };
            dst_env.resolve_workspace()?
        } else {
            env.resolve_workspace()?
        };
        if src_slice == dst_slice {
            return Err(CliError::usage(
                "E_INVALID_REQUEST: --from and --to slices must differ",
            ));
        }

        let resp = send_transfer_claims(&env.daemon_sock(), src_slice, dst_slice, dry_run)?;
        return match resp {
            TransferClaimsDaemonResponse::TransferCompleted(summary) => {
                if summary.src_slice_sha256 != src_slice || summary.dst_slice_sha256 != dst_slice {
                    return Err(CliError::integrity(
                        "E_INTEGRITY_FAILURE: lysed returned a transfer summary for another workspace",
                    ));
                }
                let mut out = io::stdout().lock();
                render_transfer_summary(&summary, &mut out)?;
                for line in transfer_diff_lines(&src_dir, &dst_dir) {
                    writeln!(out, "{line}").map_err(io_err)?;
                }
                out.flush().map_err(io_err)?;
                Ok(ExitCode::Success)
            }
            TransferClaimsDaemonResponse::Unsupported { reasons } => {
                let rs: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
                Err(CliError::unsupported(format!(
                    "E_UNSUPPORTED({})",
                    rs.join(",")
                )))
            }
            TransferClaimsDaemonResponse::Error(err) => Err(CliError::from_typed_error(err)),
        };
    }

    if from_slice.is_some() || to_slice.is_some() || dry_run {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: --from, --to, and --dry-run are valid only with `lyse claim transfer`",
        ));
    }

    // `--check` submits, waits for the claim id, then runs the check (INV-AUTH-1..2:
    // the check request carries only the claim id and mode). `--no-wait` then applies
    // to the check only.

    // Retract path: `lyse claim --retract <claim_id>`
    if let Some(claim_id) = retract_id {
        if check_mode.is_some()
            || domain_spec.is_some()
            || !stub_specs.is_empty()
            || !data_specs.is_empty()
        {
            return Err(CliError::usage(
                "E_INVALID_REQUEST: --check, --domain, --stub, and --data do not apply to --retract",
            ));
        }
        if !positional.is_empty() {
            return Err(CliError::usage(
                "E_INVALID_REQUEST: --retract does not accept positional claim arguments",
            ));
        }
        let (slice_sha256, _) = env.resolve_workspace()?;
        let req = DaemonRequest::RetractClaim {
            slice_sha256,
            claim_id,
        };
        return dispatch_claim_request(&env, &req, wait, timeout_secs, None);
    }

    if positional.first().map(String::as_str) == Some("impl") && positional.len() < 2 {
        return Err(CliError::usage(format!(
            "E_INVALID_REQUEST: `claim impl` needs <0xVA> and the C source (inline, --src <path|->, or --file <path|->)\n{IMPL_HINT}"
        )));
    }
    if positional.len() < 2 {
        return Err(CliError::usage(format!("E_INVALID_REQUEST: {USAGE}")));
    }

    if positional[0] != "impl"
        && (domain_spec.is_some()
            || !stub_specs.is_empty()
            || !data_specs.is_empty()
            || impl_file.is_some())
    {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: --domain, --stub, --data, --file, and --src apply only to `lyse claim impl`",
        ));
    }
    let submit = Submit {
        base_rev,
        propose_human,
        wait,
        timeout_secs,
        check_mode,
    };

    let kind: ClaimKind = positional[0].parse().map_err(|_| {
        CliError::usage(format!(
            "E_INVALID_REQUEST: unknown claim kind '{}' (expected name|sig|type|const|impl|note)",
            positional[0]
        ))
    })?;

    // Parse VA and typed value, validating strictly against INV-CLM-1 BEFORE contacting daemon.
    let (entry_va, claim_value) = match kind {
        ClaimKind::Name => {
            if positional.len() != 3 {
                return Err(CliError::usage(
                    "E_INVALID_REQUEST: usage: lyse claim name <0xVA> <ident>",
                ));
            }
            let va = parse_u64_any(&positional[1])?;
            (va, ClaimValue::Name(positional[2].clone()))
        }
        ClaimKind::Sig => {
            if positional.len() != 3 {
                return Err(CliError::usage(
                    "E_INVALID_REQUEST: usage: lyse claim sig <0xVA> '<C prototype>'",
                ));
            }
            let va = parse_u64_any(&positional[1])?;
            (va, ClaimValue::Sig(positional[2].clone()))
        }
        ClaimKind::Type => {
            if positional.len() != 3 {
                return Err(CliError::usage(
                    "E_INVALID_REQUEST: usage: lyse claim type <0xVA> '<struct|union|enum ...>'",
                ));
            }
            let va = parse_u64_any(&positional[1])?;
            (va, ClaimValue::Type(positional[2].clone()))
        }
        ClaimKind::Const => {
            // Accept either `lyse claim const 0x401000:4:deadbeef`
            // or `lyse claim const 0x401000 4:deadbeef`
            // or `lyse claim const 0x401000 0x401000:4:deadbeef`.
            let (va, const_str) = if positional.len() == 2 && positional[1].contains(':') {
                let parsed = parse_and_validate_const(&positional[1])
                    .map_err(|e| CliError::usage(format!("E_VALIDATION_FAILED: {e}")))?;
                return finish_claim_submit(&env, parsed.va, ClaimValue::Const(parsed), &submit);
            } else if positional.len() == 3 {
                let va = parse_u64_any(&positional[1])?;
                let spec = if positional[2].starts_with("0x") {
                    positional[2].clone()
                } else {
                    format!("0x{va:x}:{}", positional[2])
                };
                (va, spec)
            } else {
                return Err(CliError::usage(
                    "E_INVALID_REQUEST: usage: lyse claim const <0xVA> <len:hex> | 0x<va>:<len>:<hex>",
                ));
            };
            let parsed = parse_and_validate_const(&const_str)
                .map_err(|e| CliError::usage(format!("E_VALIDATION_FAILED: {e}")))?;
            (va, ClaimValue::Const(parsed))
        }
        ClaimKind::Impl => {
            let va = parse_u64_any(&positional[1])?;
            let source = match (&impl_file, positional.len()) {
                (Some(path), 2) => read_impl_source(path)?,
                (None, 3) => positional[2].clone(),
                (None, 2) => {
                    return Err(CliError::usage(format!(
                        "E_INVALID_REQUEST: missing impl source (inline '<C>', --src <path|->, or --file <path|->)\n{IMPL_HINT}"
                    )));
                }
                (Some(_), _) => {
                    return Err(CliError::usage(format!(
                        "E_INVALID_REQUEST: give the impl source once (inline, or --src/--file, not both)\n{IMPL_HINT}"
                    )));
                }
                _ => {
                    return Err(CliError::usage(format!(
                        "E_INVALID_REQUEST: too many arguments to `claim impl` (quote the C source as one argument)\n{IMPL_HINT}"
                    )));
                }
            };
            let source = prepend_data_bindings(&env, &data_specs, source)?;
            let input_domain = match domain_spec {
                Some(ref spec) => claim_spec::parse_domain_spec_with_source(spec, Some(&source))?,
                None => claim_spec::infer_domain_from_c(&source)?,
            };
            let stub_spec = stub_specs
                .iter()
                .map(|s| claim_spec::parse_stub_spec(s))
                .collect::<Result<Vec<_>, _>>()?;
            (
                va,
                ClaimValue::Impl(ImplClaimValue {
                    source,
                    stub_spec,
                    input_domain,
                }),
            )
        }
        ClaimKind::Note => {
            if positional.len() != 3 {
                return Err(CliError::usage(
                    "E_INVALID_REQUEST: usage: lyse claim note <0xVA> [--tag <tag>] '<text>'",
                ));
            }
            let va = parse_u64_any(&positional[1])?;
            let (tag, text) = if let Some(t) = note_tag {
                (t, positional[2].clone())
            } else if let Some((prefix, rest)) = positional[2].split_once(':')
                && let Ok(t) = parse_note_tag(prefix)
            {
                (t, rest.trim_start().to_string())
            } else {
                (NoteTag::Behavior, positional[2].clone())
            };
            (va, ClaimValue::Note(NoteClaimValue { tag, text }))
        }
    };

    // Strict local INV-CLM-1 validation before touching the socket.
    claim_value
        .validate()
        .map_err(|e| CliError::usage(format!("E_VALIDATION_FAILED: {e}")))?;

    finish_claim_submit(&env, entry_va, claim_value, &submit)
}

/// Prepend `--data` tables to an `impl` source as `static const` arrays (hex
/// literals only). Specs are checked before the workspace is opened, and the
/// combined source must still fit [`MAX_IMPL_SOURCE_BYTES`].
fn prepend_data_bindings(
    env: &LyseEnv,
    specs: &[String],
    source: String,
) -> Result<String, CliError> {
    if specs.is_empty() {
        return Ok(source);
    }
    data_bind::parse_data_specs(specs).map_err(|e| data_bind::with_data_hint(e, IMPL_HINT))?;
    let bindings = data_bind::resolve_data_bindings(env, specs)?;
    let decls = data_bind::render_claim_static_decls(&bindings);
    let total = decls.len() + source.len();
    if total > MAX_IMPL_SOURCE_BYTES {
        return Err(CliError::usage(format!(
            "E_VALIDATION_FAILED: impl source with --data tables is {total} bytes, over the {MAX_IMPL_SOURCE_BYTES}-byte limit ({} bytes of tables); bind fewer or wider elements (:u32/:u64)",
            decls.len()
        )));
    }
    let _ = writeln!(
        io::stderr().lock(),
        "{}",
        data_bind::format_binding_summary(&bindings)
    );
    Ok(decls + &source)
}

/// Submission options shared by every claim kind.
struct Submit {
    base_rev: u64,
    propose_human: bool,
    wait: WaitMode,
    timeout_secs: Option<u32>,
    check_mode: Option<CheckMode>,
}

/// Read `impl` source from a file or, for `-`, from stdin (capped one byte past the
/// limit so oversize input fails validation instead of being truncated silently).
fn read_impl_source(path: &Path) -> Result<String, CliError> {
    let cap = (MAX_IMPL_SOURCE_BYTES + 1) as u64;
    let mut buf = Vec::new();
    let res = if path == Path::new("-") {
        io::stdin().lock().take(cap).read_to_end(&mut buf)
    } else {
        fs::File::open(path).and_then(|f| f.take(cap).read_to_end(&mut buf))
    };
    res.map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            CliError::not_found(format!(
                "E_NOT_FOUND: impl source file {} not found\n{IMPL_HINT}",
                path.display()
            ))
        } else {
            CliError::usage(format!(
                "E_INVALID_REQUEST: cannot read impl source {}: {}",
                path.display(),
                e.kind()
            ))
        }
    })?;
    String::from_utf8(buf)
        .map_err(|_| CliError::usage("E_VALIDATION_FAILED: impl source is not UTF-8"))
}

fn finish_claim_submit(
    env: &LyseEnv,
    entry_va: u64,
    value: ClaimValue,
    submit: &Submit,
) -> Result<ExitCode, CliError> {
    let base_rev = submit.base_rev;
    let snap = WorkspaceSnapshot::open(env)?;
    let binary_sha256 = snap
        .lookup_meta("binary_sha256")?
        .and_then(|s| s.parse::<BinarySha256>().ok())
        .unwrap_or(BinarySha256(snap.slice_sha256.0));
    let slice_id = snap
        .lookup_meta("slice_id")?
        .and_then(|s| s.parse::<SliceId>().ok())
        .unwrap_or(SliceId::Thin);

    let fn_id = FnId {
        binary_sha256,
        slice_id,
        entry_va,
    };
    let idempotency_key = claim_idempotency_key(&fn_id, &snap.slice_sha256, &value, base_rev);

    let req = DaemonRequest::Claim {
        fn_id,
        slice_sha256: snap.slice_sha256,
        base_rev,
        idempotency_key,
        value,
        propose_human: submit.propose_human,
    };
    dispatch_claim_request(
        env,
        &req,
        submit.wait,
        submit.timeout_secs,
        submit.check_mode,
    )
}

/// Send a claim request. With `--no-wait` (and no `--check`), print the job ID.
/// Otherwise wait, print `claim@<id>` from the finished job and, for `--check`, run the
/// check on it (`--no-wait` then queues the check without waiting on it).
fn dispatch_claim_request(
    env: &LyseEnv,
    req: &DaemonRequest,
    wait: WaitMode,
    timeout_secs: Option<u32>,
    check_mode: Option<CheckMode>,
) -> Result<ExitCode, CliError> {
    let sock = env.daemon_sock();
    let resp = send_request(&sock, req)?;

    match resp {
        DaemonResponse::JobAccepted { job_id, .. } => {
            if !wait.blocks() && check_mode.is_none() {
                writeln!(io::stdout().lock(), "{job_id}").map_err(io_err)?;
                let _ = writeln!(
                    io::stderr(),
                    "# queued {job_id}; drop --no-wait to print claim@<id>"
                );
                return Ok(ExitCode::Success);
            }
            let submit_wait = if wait.blocks() {
                wait
            } else {
                WaitMode::Default
            };
            let t = submit_wait.timeout_secs(timeout_secs, CHECK_DEFAULT_WAIT_SECS);
            let terminal = wait_for_job(&sock, job_id, t)
                .map_err(|e| crate::cmds::check::still_running_error(e, wait, job_id))?;
            match terminal.state {
                JobState::Done => {
                    let Some(claim_id) = terminal.result_id else {
                        writeln!(io::stdout().lock(), "{job_id}").map_err(io_err)?;
                        return match check_mode {
                            Some(_) => Err(CliError::internal(format!(
                                "E_INTERNAL: job {job_id} finished without a claim id"
                            ))),
                            None => Ok(ExitCode::Success),
                        };
                    };
                    {
                        let mut out = io::stdout().lock();
                        writeln!(out, "claim@{claim_id}").map_err(io_err)?;
                        out.flush().map_err(io_err)?;
                    }
                    match check_mode {
                        Some(mode) => {
                            let source = match req {
                                DaemonRequest::Claim {
                                    value: ClaimValue::Impl(v),
                                    ..
                                } => Some(v.source.as_str()),
                                _ => None,
                            };
                            run_check_for_claim(env, claim_id, mode, wait, timeout_secs, source)
                        }
                        None => Ok(ExitCode::Success),
                    }
                }
                JobState::Failed | JobState::Canceled => {
                    if let Some(err) = terminal.error {
                        Err(CliError::job_failed(format!("job {job_id} failed: {err}")))
                    } else {
                        Err(CliError::job_failed(format!("job {job_id} failed")))
                    }
                }
                _ => Err(CliError::internal(
                    "E_INTERNAL: non-terminal state after wait",
                )),
            }
        }
        DaemonResponse::Unsupported { reasons } => {
            let rs: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
            Err(CliError::unsupported(format!(
                "E_UNSUPPORTED({})",
                rs.join(",")
            )))
        }
        DaemonResponse::Error(err) => Err(CliError::from_typed_error(err)),
        DaemonResponse::JobStatus { .. } => Err(CliError::internal(
            "E_INTERNAL: unexpected JobStatus response to claim",
        )),
        DaemonResponse::SolveTransform(_) | DaemonResponse::EvalFn(_) => Err(CliError::internal(
            "E_INTERNAL: unexpected solver response to claim",
        )),
    }
}

fn parse_note_tag(s: &str) -> Result<NoteTag, CliError> {
    match s.to_ascii_lowercase().as_str() {
        "behavior" => Ok(NoteTag::Behavior),
        "algorithm" => Ok(NoteTag::Algorithm),
        "crypto" => Ok(NoteTag::Crypto),
        "protocol" => Ok(NoteTag::Protocol),
        "error_path" => Ok(NoteTag::ErrorPath),
        "side_effect" => Ok(NoteTag::SideEffect),
        "anti_analysis" => Ok(NoteTag::AntiAnalysis),
        "todo" => Ok(NoteTag::Todo),
        "hypothesis" => Ok(NoteTag::Hypothesis),
        "calling_conv" => Ok(NoteTag::CallingConv),
        "data_layout" => Ok(NoteTag::DataLayout),
        "cross_ref" => Ok(NoteTag::CrossRef),
        _ => Err(CliError::usage(format!(
            "E_INVALID_REQUEST: unknown note tag '{s}'"
        ))),
    }
}

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
}

fn render_transfer_summary<W: Write>(
    s: &TransferClaimsResponse,
    out: &mut W,
) -> Result<(), CliError> {
    writeln!(
        out,
        "transfer from={} to={} dry_run={} matched_fns={} transferred={} downgraded_verified={} downgraded_human={} skipped_ambiguous={} skipped_unmatched={} skipped_existing={} skipped_refuted={} skipped_invalid_hash={} claims_seq={}",
        s.src_slice_sha256,
        s.dst_slice_sha256,
        u8::from(s.dry_run),
        s.matched_fns,
        s.transferred_claims,
        s.downgraded_from_verified,
        s.downgraded_from_human,
        s.skipped_ambiguous,
        s.skipped_unmatched,
        s.skipped_existing,
        s.skipped_refuted,
        s.skipped_invalid_hash,
        s.claims_seq,
    )
    .map_err(io_err)?;
    writeln!(
        out,
        "# lyse claim transfer max_tier=evidenced attestations_copied=0"
    )
    .map_err(io_err)?;
    Ok(())
}

/// Maximum per-function diff lines printed after `lyse claim transfer`.
const MAX_DIFF_LINES: usize = 64;

/// Compare application functions of two workspaces by `fn_content_hash`.
///
/// `matched` pairs a hash that is unique in both slices; `changed` lists destination
/// functions whose hash does not occur in the source. Only VAs and counts are printed
/// (INV-RED-5). Returns nothing when either `facts.db` is unavailable.
fn transfer_diff_lines(src_dir: &Path, dst_dir: &Path) -> Vec<String> {
    let (Ok(src), Ok(dst)) = (
        open_immutable_ro(&src_dir.join("facts.db")),
        open_immutable_ro(&dst_dir.join("facts.db")),
    ) else {
        return Vec::new();
    };
    diff_fn_hashes(&load_app_fn_hashes(&src), &load_app_fn_hashes(&dst))
}

fn diff_fn_hashes(src: &[(u64, String)], dst: &[(u64, String)]) -> Vec<String> {
    let mut src_by_hash: HashMap<&str, Vec<u64>> = HashMap::new();
    for (va, h) in src {
        src_by_hash.entry(h.as_str()).or_default().push(*va);
    }
    let mut dst_by_hash: HashMap<&str, Vec<u64>> = HashMap::new();
    for (va, h) in dst {
        dst_by_hash.entry(h.as_str()).or_default().push(*va);
    }

    let mut matched: Vec<(u64, u64)> = Vec::new();
    let mut changed: Vec<u64> = Vec::new();
    for (va, h) in dst {
        match (src_by_hash.get(h.as_str()), dst_by_hash.get(h.as_str())) {
            (None, _) => changed.push(*va),
            (Some(s), Some(d)) if s.len() == 1 && d.len() == 1 => matched.push((s[0], *va)),
            _ => {}
        }
    }

    let mut lines = vec![format!(
        "diff: matched={} changed={} src_fns={} dst_fns={}",
        matched.len(),
        changed.len(),
        src.len(),
        dst.len()
    )];
    let total = changed.len() + matched.len();
    lines.extend(
        changed
            .iter()
            .map(|va| format!("changed dst=0x{va:x}"))
            .chain(
                matched
                    .iter()
                    .map(|(s, d)| format!("matched src=0x{s:x} -> dst=0x{d:x}")),
            )
            .take(MAX_DIFF_LINES),
    );
    if total > MAX_DIFF_LINES {
        lines.push(format!(
            "# diff: {} more lines not shown",
            total - MAX_DIFF_LINES
        ));
    }
    lines
}

const USAGE: &str = "\
usage: lyse claim <name|sig|type|const|impl|note> <VA> <value> [--tag <tag>] [--propose-human] [--base-rev <n>] [--no-wait | --wait] [--timeout <s>] [--check bytes|equiv]
       lyse claim impl <VA> (<source> | --file <path|-> | --src <path|->) [--domain <spec>] [--stub <spec>]... [--data <spec>]... [--check bytes|equiv]
       lyse claim --retract <claim_id>
       lyse claim transfer --from <slice> [--to <slice>] [--dry-run]
  blocks by default (up to 30 s) and prints claim@<id>; --no-wait prints the job ID instead
  --domain: u64,ptr_const:0..64,ptr_mut:0..256:null (default: inferred from the C signature)
  --stub:   0x401000:2:const(0) | malloc:1:hash | <target>:<arity>:arg(N)|trap[:name]
  --data:   [name=]0xVA:LEN[:u8|u16|u32|u64|u16be|u32be|u64be] prepends target bytes
            (LEN is a decimal byte count, e.g. 0x402000:256:u8) as static const uintN_t
            <name>[LEN/width]; static const size_t <name>_len = LEN/width; (default name dat_<va>; rodata,
            initialized data, or non-function code only)";

#[cfg(test)]
mod transfer_tests {
    use super::*;
    use lyse_proto::id::SliceSha256;
    use lyse_proto::wire::{MAX_FRAME_LEN, read_frame, write_frame};
    use std::os::unix::net::UnixListener;

    #[test]
    fn renders_closed_transfer_summary() {
        let src = SliceSha256::digest(b"src");
        let dst = SliceSha256::digest(b"dst");
        let s = TransferClaimsResponse {
            src_slice_sha256: src,
            dst_slice_sha256: dst,
            claims_seq: 9,
            dry_run: true,
            matched_fns: 2,
            transferred_claims: 3,
            downgraded_from_verified: 1,
            downgraded_from_human: 1,
            skipped_ambiguous: 1,
            skipped_unmatched: 4,
            skipped_existing: 0,
            skipped_refuted: 1,
            skipped_invalid_hash: 0,
        };
        let mut buf = Vec::new();
        render_transfer_summary(&s, &mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("dry_run=1 matched_fns=2 transferred=3"));
        assert!(text.contains("downgraded_verified=1 downgraded_human=1"));
        assert!(text.contains("# lyse claim transfer max_tier=evidenced attestations_copied=0\n"));
    }

    #[test]
    fn diff_reports_changed_then_matched_hashes() {
        let src = vec![
            (0x1000, "aa".to_string()),
            (0x2000, "bb".to_string()),
            (0x3000, "dup".to_string()),
            (0x3100, "dup".to_string()),
        ];
        let dst = vec![
            (0x1010, "aa".to_string()),
            (0x2000, "cc".to_string()),
            (0x3000, "dup".to_string()),
        ];
        let lines = diff_fn_hashes(&src, &dst);
        assert_eq!(
            lines,
            vec![
                "diff: matched=1 changed=1 src_fns=4 dst_fns=3".to_string(),
                "changed dst=0x2000".to_string(),
                "matched src=0x1000 -> dst=0x1010".to_string(),
            ]
        );

        let many_src: Vec<(u64, String)> = Vec::new();
        let many_dst: Vec<(u64, String)> = (0..100).map(|i| (i, format!("h{i}"))).collect();
        let lines = diff_fn_hashes(&many_src, &many_dst);
        assert_eq!(lines.len(), 1 + MAX_DIFF_LINES + 1);
        assert_eq!(lines.last().unwrap(), "# diff: 36 more lines not shown");
    }

    #[test]
    fn send_transfer_claims_roundtrips_over_unix_socket() {
        let dir = PathBuf::from(format!("/tmp/lyse-cli-xfer-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("lysed.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let src = SliceSha256::digest(b"src-slice");
        let dst = SliceSha256::digest(b"dst-slice");
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let req: DaemonRequest = read_frame(&mut s, MAX_FRAME_LEN).unwrap();
            let reply = TransferClaimsDaemonResponse::TransferCompleted(TransferClaimsResponse {
                src_slice_sha256: src,
                dst_slice_sha256: dst,
                claims_seq: 12,
                dry_run: true,
                matched_fns: 1,
                transferred_claims: 2,
                downgraded_from_verified: 1,
                downgraded_from_human: 0,
                skipped_ambiguous: 0,
                skipped_unmatched: 0,
                skipped_existing: 0,
                skipped_refuted: 0,
                skipped_invalid_hash: 0,
            });
            write_frame(&mut s, &reply).unwrap();
            req
        });

        let resp = send_transfer_claims(&sock, src, dst, true).unwrap();
        assert!(matches!(
            resp,
            TransferClaimsDaemonResponse::TransferCompleted(TransferClaimsResponse {
                transferred_claims: 2,
                dry_run: true,
                ..
            })
        ));
        let seen = server.join().unwrap();
        assert_eq!(
            seen,
            DaemonRequest::TransferClaims {
                src_slice_sha256: src,
                dst_slice_sha256: dst,
                dry_run: true,
            }
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
