#![forbid(unsafe_code)]

//! `lyse claim <kind> <va> <value> ...`, `lyse claim --retract <claim_id>`, and
//! `lyse claim transfer --from <slice> [--to <slice>] [--dry-run]`
//! (§3.4, §4.3, §4.4, INV-CLM-1, INV-ID-4).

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
use lyse_proto::wire::{
    DaemonRequest, DaemonResponse, TransferClaimsDaemonResponse, TransferClaimsResponse,
};

use crate::cmds::{parse_claim_id_u64, parse_hex_va, parse_timeout_secs};
use crate::daemon::{DEFAULT_WAIT_TIMEOUT_SECS, send_request, send_transfer_claims, wait_for_job};
use crate::db::WorkspaceSnapshot;
use crate::env::LyseEnv;
use crate::error::CliError;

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
            || wait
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
        let (src_slice, _) = src_env.resolve_workspace()?;
        let (dst_slice, _) = if let Some(to_prefix) = to_slice {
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
                let parsed = parse_and_validate_const(&positional[1])
                    .map_err(|e| CliError::usage(format!("E_VALIDATION_FAILED: {e}")))?;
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
                    _ => Err(CliError::internal(
                        "E_INTERNAL: non-terminal state after wait",
                    )),
                }
            } else {
                Ok(ExitCode::Success)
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
