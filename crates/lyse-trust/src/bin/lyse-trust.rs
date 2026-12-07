//! Human operator CLI (`lyse-trust`, §3.1, §4.4, INV-AUTH-3).
//!
//! Subcommands:
//! - `init`: generate signing key (`0400`), host secret (`0400`), pinned `trust.pub` (`0444`),
//!   initial `claims.db`, `CHECKPOINT`, and published snapshot.
//! - `enroll-human`: enroll a human-held Ed25519 key (generating one if needed).
//! - `confirm <proposal_id>`: display the proposed claim inside `lyse_frame::frame(HumanProposal)`
//!   and confirm it as `Human` tier over `human.sock`.
//! - `retract <claim_id>`: retract any claim over `human.sock` (attestations remain immutable).
//! - `checkpoint-verify` / `verify-chain`: verify the entire hash chain and `CHECKPOINT` signature.
//! - `pubkey`: print the host Ed25519 public key and `key_id`.

use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::path::PathBuf;
use std::process::ExitCode;

use ed25519_dalek::{SigningKey, VerifyingKey};
use lexopt::prelude::*;
use lyse_proto::exit_code::ExitCode as LyseExit;
use lyse_proto::hash::{hex_decode_lower_fixed, hex_encode};
use lyse_proto::wire::{HumanRequest, HumanResponse};
use lyse_trust::crypto::{
    HostSecrets, compute_key_id, load_human_key, random_bytes, read_trust_pub, save_human_key,
    sign_human_confirm, sign_human_retract,
};
use lyse_trust::server::send_human_request;
use lyse_trust::store::{
    DEFAULT_PUBLISH_INTERVAL, TrustStore, read_claim_readonly, read_proposal_readonly,
    verify_database_chain,
};
use lyse_trust::{default_state_dir, default_trust_pub_path, format_human_proposal};

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code.as_u8()),
        Err((code, msg)) => {
            eprintln!("lyse-trust: {msg}");
            ExitCode::from(code.as_u8())
        }
    }
}

fn run() -> Result<LyseExit, (LyseExit, String)> {
    let mut parser = lexopt::Parser::from_env();
    let cmd = match parser
        .next()
        .map_err(|e| (LyseExit::UsageError, e.to_string()))?
    {
        Some(Value(v)) => v
            .into_string()
            .map_err(|_| (LyseExit::UsageError, "non-UTF-8 subcommand".to_string()))?,
        Some(Short('h') | Long("help")) | None => {
            print_usage();
            return Ok(LyseExit::Success);
        }
        Some(other) => {
            return Err((
                LyseExit::UsageError,
                format!(
                    "unexpected argument before subcommand: {}",
                    other.unexpected()
                ),
            ));
        }
    };

    match cmd.as_str() {
        "init" => cmd_init(parser),
        "enroll-human" => cmd_enroll_human(parser),
        "confirm" => cmd_confirm(parser),
        "retract" => cmd_retract(parser),
        "checkpoint-verify" | "verify-chain" => cmd_verify_chain(parser),
        "pubkey" => cmd_pubkey(parser),
        "help" => {
            print_usage();
            Ok(LyseExit::Success)
        }
        other => Err((
            LyseExit::UsageError,
            format!("unknown subcommand `{other}`"),
        )),
    }
}

fn print_usage() {
    println!(
        "Usage: lyse-trust <subcommand> [options]\n\
         \n\
         Subcommands:\n\
         \x20 init               Generate Zone 1A keys, claims.db, CHECKPOINT, and trust.pub\n\
         \x20 enroll-human       Enroll a human-held Ed25519 key (INV-AUTH-3)\n\
         \x20 confirm <id>       Frame and confirm a proposed claim as Human tier\n\
         \x20 retract <id>       Retract a claim via human.sock (attestations remain immutable)\n\
         \x20 checkpoint-verify  Verify full hash chain and signed CHECKPOINT (alias: verify-chain)\n\
         \x20 pubkey             Print the pinned host Ed25519 public key and key_id"
    );
}

fn cmd_init(mut parser: lexopt::Parser) -> Result<LyseExit, (LyseExit, String)> {
    let mut state_dir = default_state_dir();
    let mut trust_pub = default_trust_pub_path();
    let mut force = false;

    while let Some(arg) = parser
        .next()
        .map_err(|e| (LyseExit::UsageError, e.to_string()))?
    {
        match arg {
            Long("state") => {
                state_dir = PathBuf::from(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                );
            }
            Long("trust-pub") => {
                trust_pub = PathBuf::from(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                );
            }
            Long("force") => force = true,
            _ => {
                return Err((
                    LyseExit::UsageError,
                    format!("unexpected argument: {}", arg.unexpected()),
                ));
            }
        }
    }

    let trust_dir = state_dir.join("trust");
    let secrets = HostSecrets::generate()
        .map_err(|e| (LyseExit::InternalError, format!("CSPRNG failure: {e}")))?;
    secrets.save(&trust_dir, &trust_pub, force).map_err(|e| {
        (
            LyseExit::InternalError,
            format!("failed to write keys: {e}"),
        )
    })?;

    let store =
        TrustStore::open(&state_dir, secrets.clone(), DEFAULT_PUBLISH_INTERVAL).map_err(|e| {
            (
                LyseExit::InternalError,
                format!("failed to initialize claims.db: {e}"),
            )
        })?;

    println!("initialized lyse-trust state at {}", state_dir.display());
    println!("trust_pub={}", trust_pub.display());
    println!("pubkey={}", hex_encode(&secrets.public_key_bytes()));
    println!("key_id={}", hex_encode(&secrets.key_id()));
    println!("claims_seq={}", store.head_seq());
    Ok(LyseExit::Success)
}

fn cmd_enroll_human(mut parser: lexopt::Parser) -> Result<LyseExit, (LyseExit, String)> {
    let mut state_dir = default_state_dir();
    let mut human_sock: Option<PathBuf> = None;
    let mut key_out: Option<PathBuf> = None;
    let mut pubkey_hex: Option<String> = None;
    let mut label = "human".to_string();
    #[cfg(any(test, debug_assertions))]
    let mut passphrase_env: Option<String> = None;
    let mut offline = false;

    while let Some(arg) = parser
        .next()
        .map_err(|e| (LyseExit::UsageError, e.to_string()))?
    {
        match arg {
            Long("state") => {
                state_dir = PathBuf::from(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                );
            }
            Long("human-sock") => {
                human_sock = Some(PathBuf::from(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                ));
            }
            Long("key-out") => {
                key_out = Some(PathBuf::from(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                ));
            }
            Long("pubkey") => {
                pubkey_hex = Some(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?
                        .string()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                );
            }
            Long("label") => {
                label = parser
                    .value()
                    .map_err(|e| (LyseExit::UsageError, e.to_string()))?
                    .string()
                    .map_err(|e| (LyseExit::UsageError, e.to_string()))?;
            }
            #[cfg(any(test, debug_assertions))]
            Long("passphrase-env-for-test") => {
                passphrase_env = Some(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?
                        .string()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                );
            }
            Long("offline") => offline = true,
            _ => {
                return Err((
                    LyseExit::UsageError,
                    format!("unexpected argument: {}", arg.unexpected()),
                ));
            }
        }
    }

    let public_key: [u8; 32] = if let Some(hex_s) = pubkey_hex {
        let bytes = hex_decode_lower_fixed::<32>(hex_s.trim()).ok_or_else(|| {
            (
                LyseExit::UsageError,
                "invalid 64-char hex --pubkey".to_string(),
            )
        })?;
        VerifyingKey::from_bytes(&bytes).map_err(|_| {
            (
                LyseExit::UsageError,
                "invalid Ed25519 public key".to_string(),
            )
        })?;
        bytes
    } else {
        let out_path = key_out.ok_or_else(|| {
            (
                LyseExit::UsageError,
                "provide --pubkey <hex> or --key-out <path> to generate a new human key"
                    .to_string(),
            )
        })?;
        // S7 (INV-AUTH-3): ALWAYS require a non-empty passphrase for generated human keys.
        #[cfg(any(test, debug_assertions))]
        let mut passphrase = read_human_passphrase(
            passphrase_env.as_deref(),
            "Enter passphrase for new human key: ",
        )?;
        #[cfg(not(any(test, debug_assertions)))]
        let mut passphrase = read_human_passphrase("Enter passphrase for new human key: ")?;
        let raw = random_bytes::<32>()
            .map_err(|e| (LyseExit::InternalError, format!("CSPRNG failed: {e}")))?;
        let sk = SigningKey::from_bytes(&raw);
        let save_res = save_human_key(&out_path, &sk, Some(&passphrase));
        passphrase.fill(0);
        save_res.map_err(|e| {
            (
                LyseExit::InternalError,
                format!("failed to write human key: {e}"),
            )
        })?;
        sk.verifying_key().to_bytes()
    };

    let vk = VerifyingKey::from_bytes(&public_key).expect("validated above");
    let key_id = compute_key_id(&vk);

    if offline {
        let secrets = HostSecrets::load(&state_dir.join("trust")).map_err(|e| {
            (
                LyseExit::InternalError,
                format!("failed to load host secrets: {e}"),
            )
        })?;
        let mut store =
            TrustStore::open(&state_dir, secrets, DEFAULT_PUBLISH_INTERVAL).map_err(|e| {
                (
                    LyseExit::IntegrityFailure,
                    format!("store open failed: {e}"),
                )
            })?;
        store
            .enroll_human_key(key_id, public_key, &label)
            .map_err(|e| (LyseExit::InternalError, format!("enroll failed: {e}")))?;
        store
            .publish_snapshot_now()
            .map_err(|e| (LyseExit::InternalError, format!("publish failed: {e}")))?;
    } else {
        let sock = human_sock.unwrap_or_else(|| state_dir.join("run/human.sock"));
        let resp = send_human_request(&sock, &HumanRequest::EnrollHuman { public_key, key_id })
            .map_err(|e| {
                (
                    LyseExit::DaemonUnavailable,
                    format!("human.sock error: {e}"),
                )
            })?;
        match resp {
            HumanResponse::HumanEnrolled { .. } => {}
            HumanResponse::Error(err) => {
                return Err((LyseExit::InternalError, format!("enroll rejected: {err}")));
            }
            _ => {
                return Err((
                    LyseExit::InternalError,
                    "unexpected response from lyse-trustd".to_string(),
                ));
            }
        }
    }

    println!("enrolled key_id={}", hex_encode(&key_id));
    println!("pubkey={}", hex_encode(&public_key));
    Ok(LyseExit::Success)
}

fn cmd_confirm(mut parser: lexopt::Parser) -> Result<LyseExit, (LyseExit, String)> {
    let mut state_dir = default_state_dir();
    let mut human_sock: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    #[cfg(any(test, debug_assertions))]
    let mut passphrase_env: Option<String> = None;
    let mut proposal_id: Option<u64> = None;
    let mut auto_yes = false;

    while let Some(arg) = parser
        .next()
        .map_err(|e| (LyseExit::UsageError, e.to_string()))?
    {
        match arg {
            Long("state") => {
                state_dir = PathBuf::from(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                );
            }
            Long("human-sock") => {
                human_sock = Some(PathBuf::from(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                ));
            }
            Long("key-file") => {
                key_file = Some(PathBuf::from(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                ));
            }
            #[cfg(any(test, debug_assertions))]
            Long("passphrase-env-for-test") => {
                passphrase_env = Some(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?
                        .string()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                );
            }
            Long("yes") | Short('y') => auto_yes = true,
            Value(v) if proposal_id.is_none() => {
                let s = v
                    .into_string()
                    .map_err(|_| (LyseExit::UsageError, "non-UTF-8 proposal_id".to_string()))?;
                let digits = s.strip_prefix("p-").unwrap_or(&s);
                proposal_id =
                    Some(digits.parse::<u64>().map_err(|_| {
                        (LyseExit::UsageError, format!("invalid proposal_id: {s}"))
                    })?);
            }
            _ => {
                return Err((
                    LyseExit::UsageError,
                    format!("unexpected argument: {}", arg.unexpected()),
                ));
            }
        }
    }

    let pid =
        proposal_id.ok_or_else(|| (LyseExit::UsageError, "missing <proposal_id>".to_string()))?;

    let pub_db = state_dir.join("trust-pub/claims.db");
    let priv_db = state_dir.join("trust/claims.db");
    let proposal = if pub_db.exists() {
        read_proposal_readonly(&pub_db, pid, true)
    } else {
        read_proposal_readonly(&priv_db, pid, false)
    }
    .map_err(|e| {
        (
            LyseExit::InternalError,
            format!("failed to read proposal: {e}"),
        )
    })?
    .ok_or_else(|| (LyseExit::NotFound, format!("proposal {pid} not found")))?;

    // INV-AUTH-3: Always display the canonical proposed claim inside untrusted framing!
    let framed = format_human_proposal(&proposal);
    println!("{framed}");

    if !auto_yes {
        print!("Confirm proposal {pid} as Human tier? [y/N]: ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .map_err(|e| (LyseExit::InternalError, format!("stdin read failed: {e}")))?;
        let trimmed = line.trim();
        if !matches!(trimmed, "y" | "Y" | "yes" | "YES") {
            println!("aborted");
            return Ok(LyseExit::Success);
        }
    }

    let signature = if let Some(ref kf) = key_file {
        #[cfg(any(test, debug_assertions))]
        let mut passphrase =
            read_human_passphrase(passphrase_env.as_deref(), "Enter human key passphrase: ")?;
        #[cfg(not(any(test, debug_assertions)))]
        let mut passphrase = read_human_passphrase("Enter human key passphrase: ")?;
        let load_res = load_human_key(kf, Some(&passphrase));
        passphrase.fill(0);
        let sk = load_res.map_err(|e| {
            (
                LyseExit::InternalError,
                format!("failed to load human key: {e}"),
            )
        })?;
        Some(sign_human_confirm(&sk, pid, &proposal.claim.claim_hash))
    } else {
        None
    };

    let sock = human_sock.unwrap_or_else(|| state_dir.join("run/human.sock"));
    let resp = send_human_request(
        &sock,
        &HumanRequest::ConfirmProposal {
            proposal_id: pid,
            signature,
        },
    )
    .map_err(|e| {
        (
            LyseExit::DaemonUnavailable,
            format!("human.sock error: {e}"),
        )
    })?;

    match resp {
        HumanResponse::ProposalConfirmed {
            claim_id,
            rev,
            claims_seq,
        } => {
            println!("confirmed claim_id={claim_id} rev={rev} claims_seq={claims_seq} tier=human");
            Ok(LyseExit::Success)
        }
        HumanResponse::Error(err) => Err((
            LyseExit::InternalError,
            format!("confirmation rejected: {err}"),
        )),
        _ => Err((
            LyseExit::InternalError,
            "unexpected response from lyse-trustd".to_string(),
        )),
    }
}

fn cmd_retract(mut parser: lexopt::Parser) -> Result<LyseExit, (LyseExit, String)> {
    let mut state_dir = default_state_dir();
    let mut human_sock: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    #[cfg(any(test, debug_assertions))]
    let mut passphrase_env: Option<String> = None;
    let mut claim_id: Option<u64> = None;

    while let Some(arg) = parser
        .next()
        .map_err(|e| (LyseExit::UsageError, e.to_string()))?
    {
        match arg {
            Long("state") => {
                state_dir = PathBuf::from(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                );
            }
            Long("human-sock") => {
                human_sock = Some(PathBuf::from(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                ));
            }
            Long("key-file") => {
                key_file = Some(PathBuf::from(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                ));
            }
            #[cfg(any(test, debug_assertions))]
            Long("passphrase-env-for-test") => {
                passphrase_env = Some(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?
                        .string()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                );
            }
            Value(v) if claim_id.is_none() => {
                let s = v
                    .into_string()
                    .map_err(|_| (LyseExit::UsageError, "non-UTF-8 claim_id".to_string()))?;
                let digits = s.strip_prefix("claim@").unwrap_or(&s);
                claim_id = Some(
                    digits
                        .parse::<u64>()
                        .map_err(|_| (LyseExit::UsageError, format!("invalid claim_id: {s}")))?,
                );
            }
            _ => {
                return Err((
                    LyseExit::UsageError,
                    format!("unexpected argument: {}", arg.unexpected()),
                ));
            }
        }
    }

    let cid = claim_id.ok_or_else(|| (LyseExit::UsageError, "missing <claim_id>".to_string()))?;

    let signature = if let Some(ref kf) = key_file {
        let pub_db = state_dir.join("trust-pub/claims.db");
        let priv_db = state_dir.join("trust/claims.db");
        let claim = if pub_db.exists() {
            read_claim_readonly(&pub_db, cid, true)
        } else {
            read_claim_readonly(&priv_db, cid, false)
        }
        .map_err(|e| {
            (
                LyseExit::InternalError,
                format!("failed to read claim: {e}"),
            )
        })?
        .ok_or_else(|| (LyseExit::NotFound, format!("claim {cid} not found")))?;
        #[cfg(any(test, debug_assertions))]
        let mut passphrase =
            read_human_passphrase(passphrase_env.as_deref(), "Enter human key passphrase: ")?;
        #[cfg(not(any(test, debug_assertions)))]
        let mut passphrase = read_human_passphrase("Enter human key passphrase: ")?;
        let load_res = load_human_key(kf, Some(&passphrase));
        passphrase.fill(0);
        let sk = load_res.map_err(|e| {
            (
                LyseExit::InternalError,
                format!("failed to load human key: {e}"),
            )
        })?;
        Some(sign_human_retract(&sk, cid, &claim.claim_hash))
    } else {
        None
    };

    let sock = human_sock.unwrap_or_else(|| state_dir.join("run/human.sock"));
    let resp = send_human_request(
        &sock,
        &HumanRequest::RetractAny {
            claim_id: cid,
            signature,
        },
    )
    .map_err(|e| {
        (
            LyseExit::DaemonUnavailable,
            format!("human.sock error: {e}"),
        )
    })?;

    match resp {
        HumanResponse::ClaimRetracted {
            claim_id,
            claims_seq,
        } => {
            println!("retracted claim_id={claim_id} claims_seq={claims_seq}");
            Ok(LyseExit::Success)
        }
        HumanResponse::Error(err) => Err((
            LyseExit::InternalError,
            format!("retraction rejected: {err}"),
        )),
        _ => Err((
            LyseExit::InternalError,
            "unexpected response from lyse-trustd".to_string(),
        )),
    }
}

fn cmd_verify_chain(mut parser: lexopt::Parser) -> Result<LyseExit, (LyseExit, String)> {
    let mut state_dir = default_state_dir();
    let mut trust_pub = default_trust_pub_path();

    while let Some(arg) = parser
        .next()
        .map_err(|e| (LyseExit::UsageError, e.to_string()))?
    {
        match arg {
            Long("state") => {
                state_dir = PathBuf::from(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                );
            }
            Long("trust-pub") => {
                trust_pub = PathBuf::from(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                );
            }
            _ => {
                return Err((
                    LyseExit::UsageError,
                    format!("unexpected argument: {}", arg.unexpected()),
                ));
            }
        }
    }

    let vk = read_trust_pub(&trust_pub).map_err(|e| {
        (
            LyseExit::IntegrityFailure,
            format!("failed to read trust.pub: {e}"),
        )
    })?;
    let db_path = state_dir.join("trust/claims.db");
    let cp_path = state_dir.join("trust/CHECKPOINT");

    let ver = verify_database_chain(&db_path, &cp_path, &vk).map_err(|e| {
        (
            LyseExit::IntegrityFailure,
            format!("verification failed: {e}"),
        )
    })?;

    println!(
        "ok db_head_seq={} checkpoint_seq={} head_hash={} recovered_ahead={}",
        ver.db_head_seq, ver.checkpoint_seq, ver.db_head_hash, ver.recovered_ahead
    );
    Ok(LyseExit::Success)
}

fn cmd_pubkey(mut parser: lexopt::Parser) -> Result<LyseExit, (LyseExit, String)> {
    let mut state_dir = default_state_dir();
    let mut trust_pub = default_trust_pub_path();

    while let Some(arg) = parser
        .next()
        .map_err(|e| (LyseExit::UsageError, e.to_string()))?
    {
        match arg {
            Long("state") => {
                state_dir = PathBuf::from(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                );
            }
            Long("trust-pub") => {
                trust_pub = PathBuf::from(
                    parser
                        .value()
                        .map_err(|e| (LyseExit::UsageError, e.to_string()))?,
                );
            }
            _ => {
                return Err((
                    LyseExit::UsageError,
                    format!("unexpected argument: {}", arg.unexpected()),
                ));
            }
        }
    }

    let vk = if trust_pub.exists() {
        read_trust_pub(&trust_pub).map_err(|e| {
            (
                LyseExit::IntegrityFailure,
                format!("failed to read trust.pub: {e}"),
            )
        })?
    } else {
        HostSecrets::load(&state_dir.join("trust"))
            .map_err(|e| {
                (
                    LyseExit::NotFound,
                    format!("failed to load signing key: {e}"),
                )
            })?
            .verifying_key()
    };

    let kid = compute_key_id(&vk);
    println!("pubkey={}", hex_encode(&vk.to_bytes()));
    println!("key_id={}", hex_encode(&kid));
    Ok(LyseExit::Success)
}

/// RAII guard restoring terminal `ECHO` flags on `/dev/tty` when dropped.
struct TermiosEchoGuard {
    fd: RawFd,
    orig: libc::termios,
}

impl Drop for TermiosEchoGuard {
    fn drop(&mut self) {
        // SAFETY: `self.fd` is still open while this guard lives and `self.orig` came from `tcgetattr`.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

/// Read a non-empty human-key passphrase (INV-AUTH-3, S7, S21).
///
/// Release builds ONLY read directly from `/dev/tty` with terminal echo disabled via `termios`.
/// Debug/test builds additionally allow `--passphrase-env-for-test` for automated test harnesses.
#[cfg(any(test, debug_assertions))]
fn read_human_passphrase(
    test_env_var: Option<&str>,
    prompt: &str,
) -> Result<Vec<u8>, (LyseExit, String)> {
    if let Some(name) = test_env_var {
        let val = std::env::var(name).map_err(|_| {
            (
                LyseExit::UsageError,
                format!("passphrase env var `{name}` is not set"),
            )
        })?;
        let bytes = val.into_bytes();
        if bytes.is_empty() {
            return Err((
                LyseExit::UsageError,
                "human key passphrase must not be empty (INV-AUTH-3)".to_string(),
            ));
        }
        return Ok(bytes);
    }
    read_human_passphrase_tty(prompt)
}

/// Read a non-empty human-key passphrase directly from `/dev/tty` with echo disabled (INV-AUTH-3, S21).
#[cfg(not(any(test, debug_assertions)))]
fn read_human_passphrase(prompt: &str) -> Result<Vec<u8>, (LyseExit, String)> {
    read_human_passphrase_tty(prompt)
}

fn read_human_passphrase_tty(prompt: &str) -> Result<Vec<u8>, (LyseExit, String)> {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| {
            (
                LyseExit::UsageError,
                format!(
                    "failed to open /dev/tty for human key passphrase (INV-AUTH-3 requires interactive TTY): {e}"
                ),
            )
        })?;

    let fd = tty.as_raw_fd();
    let mut orig: libc::termios = unsafe { core::mem::zeroed() };
    // SAFETY: `fd` is an open `/dev/tty` descriptor and `orig` is a valid `termios` buffer.
    if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
        return Err((
            LyseExit::InternalError,
            format!("tcgetattr(/dev/tty) failed: {}", io::Error::last_os_error()),
        ));
    }

    let mut no_echo = orig;
    no_echo.c_lflag &= !libc::ECHO;
    // SAFETY: clears `ECHO` on `fd`; restored unconditionally when `_echo_guard` drops.
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) } != 0 {
        return Err((
            LyseExit::InternalError,
            format!("tcsetattr(/dev/tty) failed: {}", io::Error::last_os_error()),
        ));
    }
    let _echo_guard = TermiosEchoGuard { fd, orig };

    let _ = tty.write_all(prompt.as_bytes());
    let _ = tty.flush();

    let mut line = String::new();
    {
        let mut reader = BufReader::new(&tty);
        reader.read_line(&mut line).map_err(|e| {
            (
                LyseExit::InternalError,
                format!("failed reading passphrase from /dev/tty: {e}"),
            )
        })?;
    }
    let _ = tty.write_all(b"\n");
    let _ = tty.flush();

    while matches!(line.as_bytes().last(), Some(b'\n' | b'\r')) {
        line.pop();
    }
    if line.is_empty() {
        return Err((
            LyseExit::UsageError,
            "human key passphrase must not be empty (INV-AUTH-3)".to_string(),
        ));
    }
    Ok(line.into_bytes())
}
