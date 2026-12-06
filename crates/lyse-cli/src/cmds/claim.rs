#![forbid(unsafe_code)]

//! `lyse claim <kind> <va> <value> ...` and `lyse claim --retract <claim_id>` (§3.4, §4.4, INV-CLM-1, INV-ID-4).

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use lexopt::prelude::*;
use lyse_proto::claim::{
    ClaimKind, ClaimValue, ImplClaimValue, NoteClaimValue, NoteTag, claim_idempotency_key,
    parse_and_validate_const,
};
use lyse_proto::exit_code::ExitCode;
use lyse_proto::id::{BinarySha256, FnId, JobState, SliceId};
use lyse_proto::wire::{DaemonRequest, DaemonResponse};

use crate::cmds::{parse_claim_id_u64, parse_hex_va, parse_timeout_secs};
use crate::daemon::{DEFAULT_WAIT_TIMEOUT_SECS, send_request, wait_for_job};
use crate::db::WorkspaceSnapshot;
use crate::env::LyseEnv;
use crate::error::CliError;

pub fn execute(parser: &mut lexopt::Parser, ws_flag: &mut Option<String>) -> Result<ExitCode, CliError> {
    let mut retract_id: Option<u64> = None;
    let mut propose_human = false;
    let mut base_rev: u64 = 0;
    let mut note_tag: Option<NoteTag> = None;
    let mut impl_file: Option<PathBuf> = None;
    let mut wait = false;
    let mut timeout_secs: Option<u32> = None;
    let mut positional: Vec<String> = Vec::new();

    while let Some(arg) = parser
        .next()
        .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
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
            }
            Long("tag") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                note_tag = Some(parse_note_tag(&v)?);
            }
            Long("file") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                impl_file = Some(PathBuf::from(v));
            }
            Long("wait") => wait = true,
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
            _ => {
                return Err(CliError::usage(format!(
                    "E_INVALID_REQUEST: unexpected argument to `claim`: {}",
                    arg.unexpected()
                )));
            }
        }
    }

    let env = LyseEnv::from_process(ws_flag.clone());

    // Retract path: `lyse claim --retract <claim_id>`
    if let Some(claim_id) = retract_id {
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
        return dispatch_claim_request(&env, &req, wait, timeout_secs);
    }

    if positional.len() < 2 {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: usage: lyse claim <name|sig|type|const|impl|note> <0xVA> <value> [--tag <tag>] [--file <path>] [--propose-human] [--base-rev <n>] [--wait] [--timeout <s>]",
        ));
    }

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
            let va = parse_hex_va(&positional[1])?;
            (va, ClaimValue::Name(positional[2].clone()))
        }
        ClaimKind::Sig => {
            if positional.len() != 3 {
                return Err(CliError::usage(
                    "E_INVALID_REQUEST: usage: lyse claim sig <0xVA> '<C prototype>'",
                ));
            }
            let va = parse_hex_va(&positional[1])?;
            (va, ClaimValue::Sig(positional[2].clone()))
        }
        ClaimKind::Type => {
            if positional.len() != 3 {
                return Err(CliError::usage(
                    "E_INVALID_REQUEST: usage: lyse claim type <0xVA> '<struct|union|enum ...>'",
                ));
            }
            let va = parse_hex_va(&positional[1])?;
            (va, ClaimValue::Type(positional[2].clone()))
        }
        ClaimKind::Const => {
            // Accept either `lyse claim const 0x401000:4:deadbeef`
            // or `lyse claim const 0x401000 4:deadbeef`
            // or `lyse claim const 0x401000 0x401000:4:deadbeef`.
            let (va, const_str) = if positional.len() == 2 && positional[1].contains(':') {
                let parsed = parse_and_validate_const(&positional[1]).map_err(|e| {
                    CliError::usage(format!("E_VALIDATION_FAILED: {e}"))
                })?;
                return finish_claim_submit(
                    &env,
                    parsed.va,
                    ClaimValue::Const(parsed),
                    base_rev,
                    propose_human,
                    wait,
                    timeout_secs,
                );
            } else if positional.len() == 3 {
                let va = parse_hex_va(&positional[1])?;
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
            let va = parse_hex_va(&positional[1])?;
            let source = if let Some(ref path) = impl_file {
                fs::read_to_string(path).map_err(|e| {
                    if e.kind() == io::ErrorKind::NotFound {
                        CliError::not_found(format!(
                            "E_NOT_FOUND: impl source file {} not found",
                            path.display()
                        ))
                    } else {
                        CliError::usage(format!(
                            "E_INVALID_REQUEST: cannot read impl source {}: {}",
                            path.display(),
                            e.kind()
                        ))
                    }
                })?
            } else if positional.len() == 3 {
                positional[2].clone()
            } else {
                return Err(CliError::usage(
                    "E_INVALID_REQUEST: usage: lyse claim impl <0xVA> (<source> | --file <path>)",
                ));
            };
            (
                va,
                ClaimValue::Impl(ImplClaimValue {
                    source,
                    stub_spec: Vec::new(),
                    input_domain: Vec::new(),
                }),
            )
        }
        ClaimKind::Note => {
            if positional.len() != 3 {
                return Err(CliError::usage(
                    "E_INVALID_REQUEST: usage: lyse claim note <0xVA> [--tag <tag>] '<text>'",
                ));
            }
            let va = parse_hex_va(&positional[1])?;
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

    finish_claim_submit(
        &env,
        entry_va,
        claim_value,
        base_rev,
        propose_human,
        wait,
        timeout_secs,
    )
}

fn finish_claim_submit(
    env: &LyseEnv,
    entry_va: u64,
    value: ClaimValue,
    base_rev: u64,
    propose_human: bool,
    wait: bool,
    timeout_secs: Option<u32>,
) -> Result<ExitCode, CliError> {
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
        propose_human,
    };
    dispatch_claim_request(env, &req, wait, timeout_secs)
}

fn dispatch_claim_request(
    env: &LyseEnv,
    req: &DaemonRequest,
    wait: bool,
    timeout_secs: Option<u32>,
) -> Result<ExitCode, CliError> {
    let sock = env.daemon_sock();
    let resp = send_request(&sock, req)?;
    let mut out = io::stdout().lock();

    match resp {
        DaemonResponse::JobAccepted { job_id, .. } => {
            writeln!(out, "{job_id}").map_err(io_err)?;
            if wait {
                let t = timeout_secs.unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS);
                let terminal = wait_for_job(&sock, job_id, t)?;
                match terminal.state {
                    JobState::Done => Ok(ExitCode::Success),
                    JobState::Failed | JobState::Canceled => {
                        if let Some(err) = terminal.error {
                            Err(CliError::job_failed(format!("job {job_id} failed: {err}")))
                        } else {
                            Err(CliError::job_failed(format!("job {job_id} failed")))
                        }
                    }
                    _ => Err(CliError::internal("E_INTERNAL: non-terminal state after wait")),
                }
            } else {
                Ok(ExitCode::Success)
            }
        }
        DaemonResponse::Unsupported { reasons } => {
            let rs: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
            Err(CliError::unsupported(format!("E_UNSUPPORTED({})", rs.join(","))))
        }
        DaemonResponse::Error(err) => Err(CliError::from_typed_error(err)),
        DaemonResponse::JobStatus { .. } => Err(CliError::internal(
            "E_INTERNAL: unexpected JobStatus response to claim",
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
