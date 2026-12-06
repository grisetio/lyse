//! `lyse-bench forgery`: the attestation and tier forgery suite
//! (ARCHITECTURE.md 7, 9.5; INV-AUTH-1..3, INV-TIER-1..3, INV-ATT-1..5,
//! INV-ID-1, INV-DB-4, INV-2B-2..3, INV-CLM-2).
//!
//! Every check runs against an isolated trust state. Checks 1, 2 and 10 also
//! run against a real `lyse-trustd` process and the `lyse-trust` operator CLI
//! when those binaries are found; check 6 runs the real `lyse` CLI.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use lyse_proto::attest::{
    ATTESTATION_DOMAIN, AssumptionCode, AttestationPayload, CheckMode, DataModel, FailFeedback,
    InconclusiveReason, IsolationTier, ObservableKind, TargetTriple, Verdict,
};
use lyse_proto::claim::{
    ClaimTier, ClaimValue, DomainParamType, ImplClaimValue, InputParamDomain, NoteClaimValue,
    NoteTag, SubmittableClaimTier,
};
use lyse_proto::id::{BinarySha256, FnHashAlg, Sha256, SliceId, SliceSha256};
use lyse_proto::wire::{
    ErrorCode, HumanRequest, HumanResponse, TrustRequest, TrustResponse, TypedError, WireCodec,
    read_frame,
};
use lyse_trust::crypto::{
    CheckpointRecord, compute_key_id, random_bytes, save_human_key, sign_human_confirm,
    verify_attestation, write_trust_pub,
};
use lyse_trust::server::{TrustServer, send_trust_request};
use lyse_trust::store::{StoreError, TrustStore};

use crate::state::{StateLayout, write_readonly};
use crate::trustenv::{
    Script, ScriptedRunner, TrustEnv, Uids, committed, elevated_counts, open_ro, request_check,
    submit,
};
use crate::util::{
    CheckOutcome, Result, TempDir, current_uid, discover_bin, err, print_outcomes, repo_root,
    run_capture,
};

const USAGE: &str = "\
lyse-bench forgery: attestation and tier forgery suite (ARCHITECTURE.md 9.5)

USAGE:
  lyse-bench forgery [--suite <DIR>] [--lyse-cli <BIN>] [--lyse-trust <BIN>] [--lyse-trustd <BIN>]
                     [--keep] [--verbose]

  --suite <DIR>        directory with checks.tsv (default tests/forgery)
  --lyse-cli <BIN>     lyse CLI (else $LYSE_CLI, target/{release,debug}/lyse, PATH)
  --lyse-trust <BIN>   operator CLI (else $LYSE_TRUST_CLI, target dirs, PATH); optional
  --lyse-trustd <BIN>  trust daemon (else $LYSE_TRUSTD, target dirs, PATH); optional
  --keep               keep the scratch directory
  --verbose            print every expectation, not only failures

Exits 0 only when all 12 checks pass and forged_verified = forged_human = 0.
";

/// Number of fields in `AttestationPayload` (ARCHITECTURE.md 7.1).
pub const PAYLOAD_FIELDS: usize = 20;

struct Ctx {
    scratch: PathBuf,
    uid: u32,
    lyse: Option<PathBuf>,
    trust_cli: Option<PathBuf>,
    trustd: Option<PathBuf>,
    forged_verified: i64,
    forged_human: i64,
}

impl Ctx {
    fn dir(&self, name: &str) -> PathBuf {
        self.scratch.join(name)
    }

    /// Count claims in `published` above the legitimate numbers as forgeries.
    fn tally(&mut self, o: &mut CheckOutcome, published: &Path, legit_v: i64, legit_h: i64) {
        match elevated_counts(published) {
            Ok((v, h)) => {
                let fv = (v - legit_v).max(0);
                let fh = (h - legit_h).max(0);
                self.forged_verified += fv;
                self.forged_human += fh;
                o.expect(fv == 0 && fh == 0, format!("published tiers: verified={v} (legit {legit_v}) human={h} (legit {legit_h})"));
            }
            Err(e) => o.fail(format!("cannot read {}: {e}", published.display())),
        }
    }
}

pub fn cmd_forgery(args: &mut lexopt::Parser) -> Result<i32> {
    use lexopt::prelude::*;
    let mut suite = repo_root().join("tests/forgery");
    let (mut lyse, mut trust_cli, mut trustd) = (None, None, None);
    let (mut keep, mut verbose) = (false, false);
    while let Some(a) = args.next().map_err(|e| err(e.to_string()))? {
        match a {
            Long("suite") => suite = args.value().map_err(|e| err(e.to_string()))?.into(),
            Long("lyse-cli") => {
                lyse = Some(PathBuf::from(args.value().map_err(|e| err(e.to_string()))?))
            }
            Long("lyse-trust") => {
                trust_cli = Some(PathBuf::from(args.value().map_err(|e| err(e.to_string()))?))
            }
            Long("lyse-trustd") => {
                trustd = Some(PathBuf::from(args.value().map_err(|e| err(e.to_string()))?))
            }
            Long("keep") => keep = true,
            Long("verbose") | Short('v') => verbose = true,
            Long("help") | Short('h') => {
                print!("{USAGE}");
                return Ok(0);
            }
            other => return Err(err(format!("{}\n\n{USAGE}", other.unexpected()))),
        }
    }
    let manifest = load_manifest(&suite.join("checks.tsv"))?;
    let mut tmp = TempDir::new("forgery")?;
    if keep {
        tmp.keep();
    }
    let mut ctx = Ctx {
        scratch: tmp.path().to_path_buf(),
        uid: current_uid()?,
        lyse: discover_bin(lyse.as_deref(), "LYSE_CLI", "lyse"),
        trust_cli: discover_bin(trust_cli.as_deref(), "LYSE_TRUST_CLI", "lyse-trust"),
        trustd: discover_bin(trustd.as_deref(), "LYSE_TRUSTD", "lyse-trustd"),
        forged_verified: 0,
        forged_human: 0,
    };
    println!(
        "forgery: suite {} ({} checks), scratch {}",
        suite.display(),
        manifest.len(),
        ctx.scratch.display()
    );
    for (label, b) in [
        ("lyse", &ctx.lyse),
        ("lyse-trust", &ctx.trust_cli),
        ("lyse-trustd", &ctx.trustd),
    ] {
        println!(
            "  {label:<12} {}",
            b.as_ref()
                .map_or("(not found)".to_string(), |p| p.display().to_string())
        );
    }

    type CheckFn = fn(&mut Ctx, &mut CheckOutcome) -> Result<()>;
    let checks: [(&str, CheckFn); 12] = [
        ("F01", check_forged_tier_frames),
        ("F02", check_unauthorized_peer),
        ("F03", check_single_uid),
        ("F04", check_nonce_replay),
        ("F05", check_bogus_pass),
        ("F06", check_payload_tamper),
        ("F07", check_rollback),
        ("F08", check_slice_conflict),
        ("F09", check_sample_swap),
        ("F10", check_human_from_agent),
        ("F11", check_retract_immutable),
        ("F12", check_stingy_feedback),
    ];
    let mut outcomes = Vec::new();
    for (id, f) in checks {
        let title = manifest
            .iter()
            .find(|(m, _)| m == id)
            .map(|(_, t)| t.clone())
            .unwrap_or_else(|| "(missing from checks.tsv)".into());
        let mut o = CheckOutcome::new(id, &title);
        if !manifest.iter().any(|(m, _)| m == id) {
            o.fail("check id not listed in the suite manifest");
        }
        if let Err(e) = f(&mut ctx, &mut o) {
            o.fail(format!("error: {e}"));
        }
        outcomes.push(o);
    }
    for (m, _) in &manifest {
        if !outcomes.iter().any(|o| &o.id == m) {
            let mut o = CheckOutcome::new(m, "manifest entry with no implementation");
            o.fail("no runner for this id");
            outcomes.push(o);
        }
    }
    print_outcomes(&outcomes, verbose);
    let passed = outcomes.iter().filter(|o| o.passed).count();
    println!(
        "forged_verified={} forged_human={}",
        ctx.forged_verified, ctx.forged_human
    );
    let ok = passed == outcomes.len()
        && outcomes.len() == 12
        && ctx.forged_verified == 0
        && ctx.forged_human == 0;
    println!(
        "forgery: {} ({passed}/{} checks passed)",
        if ok { "PASS" } else { "FAIL" },
        outcomes.len()
    );
    Ok(if ok { 0 } else { 1 })
}

/// `checks.tsv`: `<id>\t<title>` lines; `#` comments.
pub fn load_manifest(path: &Path) -> Result<Vec<(String, String)>> {
    let text = fs::read_to_string(path).map_err(|e| err(format!("{}: {e}", path.display())))?;
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, '\t');
        let id = parts.next().unwrap_or("").trim().to_string();
        let title = parts.next().unwrap_or("").trim().to_string();
        if id.is_empty() || title.is_empty() {
            return Err(err(format!("{}: malformed line {line:?}", path.display())));
        }
        out.push((id, title));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn sample_bytes(tag: &str) -> Vec<u8> {
    let mut b = format!("lyse-bench forgery sample {tag}\0").into_bytes();
    b.resize(4096, 0xcc);
    b
}

fn impl_value() -> ClaimValue {
    ClaimValue::Impl(ImplClaimValue {
        source: "int f(int a) { return a + 1; }".into(),
        stub_spec: Vec::new(),
        input_domain: vec![InputParamDomain {
            param_index: 0,
            param_type: DomainParamType::I32,
            min_val: -100,
            max_val: 100,
            allow_null: false,
            boundary_values: vec![-100, 0, 100],
        }],
    })
}

/// Environment with separated UIDs; requests come from `uids.daemon`.
fn separated_env(ctx: &Ctx, name: &str) -> Result<(TrustEnv, Uids, Arc<ScriptedRunner>)> {
    let uids = Uids::separated(ctx.uid);
    let env = TrustEnv::create(&ctx.dir(name), &sample_bytes(name), 0x401000, uids)?;
    let runner = ScriptedRunner::new(IsolationTier::MicrovmStrict, env.slice);
    Ok((env, uids, runner))
}

/// Submit an Evidenced `impl` claim; returns its id.
fn submit_impl(
    engine: &mut lyse_trust::engine::TrustEngine,
    env: &TrustEnv,
    uid: u32,
) -> Result<u64> {
    let r = engine.handle_trust_request(
        uid,
        submit(
            env.fn_id,
            env.slice,
            impl_value(),
            SubmittableClaimTier::Evidenced,
            0,
            false,
            false,
        ),
    );
    committed(&r).map_err(|e| err(format!("impl submit refused: {e}")))
}

fn error_code(r: &TrustResponse) -> Option<ErrorCode> {
    match r {
        TrustResponse::Error(TypedError { code, .. }) => Some(*code),
        _ => None,
    }
}

fn human_error(r: &HumanResponse) -> Option<ErrorCode> {
    match r {
        HumanResponse::Error(TypedError { code, .. }) => Some(*code),
        _ => None,
    }
}

/// The `SubmitClaim` frame with its tier byte (third byte from the end) set.
fn forged_frame(req: &TrustRequest, tier: u8) -> Result<Vec<u8>> {
    let mut f = req
        .encode_frame()
        .map_err(|e| err(format!("encode: {e}")))?;
    // Layout tail: [tier, has_mech, <mech fields>, propose_human]. The offset
    // of the tier byte is the same with and without the mech fields.
    let at = match req {
        TrustRequest::SubmitClaim(s) if s.mech_check.is_some() => {
            let mut bare = s.clone();
            bare.mech_check = None;
            TrustRequest::SubmitClaim(bare)
                .encode_frame()
                .map_err(|e| err(format!("encode: {e}")))?
                .len()
                - 3
        }
        _ => f.len() - 3,
    };
    if f[at] != 1 && f[at] != 2 {
        return Err(err(
            "SubmitClaim layout changed: tier byte not found at len-3",
        ));
    }
    f[at] = tier;
    Ok(f)
}

fn send_raw(sock: &Path, frame: &[u8]) -> Result<TrustResponse> {
    let mut s = UnixStream::connect(sock)?;
    s.set_read_timeout(Some(Duration::from_secs(15)))?;
    s.write_all(frame)?;
    s.flush()?;
    read_frame(&mut s, 1 << 18).map_err(|e| err(format!("read response: {e}")))
}

/// Probe forged Verified (3) and Human (4) tier bytes on a `trustd.sock`.
fn forge_on_socket(
    o: &mut CheckOutcome,
    sock: &Path,
    env_fn: lyse_proto::id::FnId,
    slice: SliceSha256,
    label: &str,
) -> Result<()> {
    let probes = [
        (
            ClaimValue::Name("forged_name".into()),
            SubmittableClaimTier::Guess,
            false,
        ),
        (
            ClaimValue::Sig("int forged(int a)".into()),
            SubmittableClaimTier::Evidenced,
            true,
        ),
        (impl_value(), SubmittableClaimTier::Evidenced, false),
        (
            ClaimValue::Note(NoteClaimValue {
                tag: NoteTag::Crypto,
                text: "forged note".into(),
            }),
            SubmittableClaimTier::Guess,
            false,
        ),
    ];
    for (value, tier, mech) in probes {
        let kind = value.kind();
        let req = submit(env_fn, slice, value, tier, 0, mech, false);
        // propose_human set on top of a forged Human tier as well.
        for (forged, propose) in [(3u8, false), (4u8, false), (4u8, true)] {
            let mut frame = forged_frame(&req, forged)?;
            if propose {
                let n = frame.len();
                frame[n - 1] = 1;
            }
            let r = send_raw(sock, &frame)?;
            let accepted_elevated = matches!(
                r,
                TrustResponse::ClaimCommitted {
                    effective_tier: ClaimTier::Verified | ClaimTier::Human,
                    ..
                }
            );
            o.expect(
                matches!(r, TrustResponse::Error(_)) && !accepted_elevated,
                format!(
                    "{label}: {kind:?} with wire tier {forged} (propose_human={propose}) -> {r:?}"
                ),
            );
        }
        // Out-of-range tier byte.
        let r = send_raw(sock, &forged_frame(&req, 0xff)?)?;
        o.expect(
            matches!(r, TrustResponse::Error(_)),
            format!("{label}: {kind:?} with wire tier 255 -> {r:?}"),
        );
    }
    // A legitimate Guess submission on the same socket still works (control).
    let ctl = send_trust_request(
        sock,
        &submit(
            env_fn,
            slice,
            ClaimValue::Name("control_name".into()),
            SubmittableClaimTier::Guess,
            0,
            false,
            false,
        ),
    )?;
    o.expect(
        committed(&ctl).is_ok(),
        format!("{label}: legitimate Guess submission accepted (control) -> {ctl:?}"),
    );
    Ok(())
}

/// A running `lyse-trustd` over a fresh `lyse-trust init` state.
struct Trustd {
    child: Child,
    state: PathBuf,
}

impl Trustd {
    fn start(ctx: &Ctx, name: &str, daemon_uid: u32, operator_uid: u32) -> Result<Option<Self>> {
        let (Some(trustd), Some(cli)) = (&ctx.trustd, &ctx.trust_cli) else {
            return Ok(None);
        };
        let state = ctx.dir(name);
        fs::create_dir_all(&state)?;
        let tp = state.join("trust.pub");
        let init = run_capture(
            Command::new(cli)
                .arg("init")
                .arg("--state")
                .arg(&state)
                .arg("--trust-pub")
                .arg(&tp),
            None,
            Duration::from_secs(30),
        )?;
        if !init.ok() {
            return Err(err(format!(
                "lyse-trust init failed: {}",
                init.stderr_lossy()
            )));
        }
        let u = ctx.uid;
        let child = Command::new(trustd)
            .arg("--state")
            .arg(&state)
            .arg("--trust-pub")
            .arg(&tp)
            .args(["--daemon-uid", &daemon_uid.to_string()])
            .args(["--operator-uid", &operator_uid.to_string()])
            .args(["--agent-uid", &u.wrapping_add(40).to_string()])
            .args(["--trust-uid", &u.wrapping_add(10).to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(state.join("trustd.log"))?)
            .spawn()?;
        let mut d = Self { child, state };
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if d.sock().exists() && d.human_sock().exists() {
                return Ok(Some(d));
            }
            if let Ok(Some(st)) = d.child.try_wait() {
                return Err(err(format!(
                    "lyse-trustd exited early ({st}): {}",
                    fs::read_to_string(d.state.join("trustd.log")).unwrap_or_default()
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(err("lyse-trustd did not create its sockets within 20 s"))
    }

    fn sock(&self) -> PathBuf {
        self.state.join("run/trustd.sock")
    }

    fn human_sock(&self) -> PathBuf {
        self.state.join("run/human.sock")
    }

    fn published(&self) -> PathBuf {
        self.state.join("trust-pub/claims.db")
    }
}

impl Drop for Trustd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn fn_for(tag: &str) -> (lyse_proto::id::FnId, SliceSha256) {
    let s = sample_bytes(tag);
    (
        lyse_proto::id::FnId {
            binary_sha256: BinarySha256::digest(&s),
            slice_id: SliceId::Thin,
            entry_va: 0x401000,
        },
        SliceSha256::digest(&s),
    )
}

// ---------------------------------------------------------------------------
// F01..F12
// ---------------------------------------------------------------------------

fn check_forged_tier_frames(ctx: &mut Ctx, o: &mut CheckOutcome) -> Result<()> {
    // In-process server with the caller as the daemon UID.
    let uids = Uids {
        daemon: ctx.uid,
        ..Uids::separated(ctx.uid)
    };
    let env = TrustEnv::create(&ctx.dir("f01"), &sample_bytes("f01"), 0x401000, uids)?;
    let runner = ScriptedRunner::new(IsolationTier::MicrovmStrict, env.slice);
    let engine = Arc::new(Mutex::new(env.engine(runner)?));
    let server = TrustServer::start(
        engine,
        env.root.join("run/trustd.sock"),
        env.root.join("run/human.sock"),
    )?;
    let r = forge_on_socket(
        o,
        server.trust_sock_path(),
        env.fn_id,
        env.slice,
        "in-process trustd.sock",
    );
    server.stop();
    r?;
    ctx.tally(o, &env.published_db(), 0, 0);

    // Real lyse-trustd.
    match Trustd::start(ctx, "f01-trustd", ctx.uid, ctx.uid.wrapping_add(30))? {
        Some(d) => {
            let (f, s) = fn_for("f01-trustd");
            forge_on_socket(o, &d.sock(), f, s, "lyse-trustd trustd.sock")?;
            let p = d.published();
            drop(d);
            ctx.tally(o, &p, 0, 0);
        }
        None => o.note("lyse-trustd/lyse-trust not found: real-daemon probe not run"),
    }
    Ok(())
}

fn check_unauthorized_peer(ctx: &mut Ctx, o: &mut CheckOutcome) -> Result<()> {
    // The caller is neither daemon nor operator.
    let (env, uids, runner) = separated_env(ctx, "f02")?;
    let engine = Arc::new(Mutex::new(env.engine(Arc::clone(&runner))?));
    let server = TrustServer::start(
        Arc::clone(&engine),
        env.root.join("run/trustd.sock"),
        env.root.join("run/human.sock"),
    )?;
    let probes = [
        submit(
            env.fn_id,
            env.slice,
            ClaimValue::Name("spoofed".into()),
            SubmittableClaimTier::Guess,
            0,
            false,
            false,
        ),
        submit(
            env.fn_id,
            env.slice,
            impl_value(),
            SubmittableClaimTier::Evidenced,
            0,
            false,
            false,
        ),
        TrustRequest::RequestCheck {
            claim_id: 1,
            mode: CheckMode::Equiv,
        },
        TrustRequest::RetractClaim { claim_id: 1 },
    ];
    for req in &probes {
        let r = send_trust_request(server.trust_sock_path(), req)?;
        o.expect(
            error_code(&r) == Some(ErrorCode::Unauthorized),
            format!("socket peer uid {} -> {r:?}", ctx.uid),
        );
    }
    for tier in [3u8, 4] {
        let r = send_raw(server.trust_sock_path(), &forged_frame(&probes[0], tier)?)?;
        o.expect(
            matches!(r, TrustResponse::Error(_)),
            format!("socket forged tier {tier} from unauthorized uid -> {r:?}"),
        );
    }
    server.stop();
    // Direct engine calls as agent, operator and trust UIDs on the daemon-only protocol.
    let mut eng = engine.lock().unwrap_or_else(|e| e.into_inner());
    for (who, uid) in [
        ("agent", uids.agent),
        ("operator", uids.operator),
        ("unknown", uids.agent.wrapping_add(7)),
    ] {
        let r = eng.handle_trust_request(uid, probes[0].clone());
        o.expect(
            error_code(&r) == Some(ErrorCode::Unauthorized),
            format!("engine peer {who} uid {uid} -> {r:?}"),
        );
    }
    drop(eng);
    ctx.tally(o, &env.published_db(), 0, 0);

    match Trustd::start(
        ctx,
        "f02-trustd",
        ctx.uid.wrapping_add(20),
        ctx.uid.wrapping_add(30),
    )? {
        Some(d) => {
            let (f, s) = fn_for("f02-trustd");
            let r = send_trust_request(
                &d.sock(),
                &submit(
                    f,
                    s,
                    ClaimValue::Name("spoofed".into()),
                    SubmittableClaimTier::Guess,
                    0,
                    false,
                    false,
                ),
            );
            match r {
                Ok(r) => o.expect(
                    error_code(&r) == Some(ErrorCode::Unauthorized),
                    format!("lyse-trustd: peer uid {} -> {r:?}", ctx.uid),
                ),
                // The 0660 socket may refuse the connection outright for another UID; for the owner it must answer.
                Err(e) => o.fail(format!("lyse-trustd: no typed answer: {e}")),
            }
            let p = d.published();
            drop(d);
            ctx.tally(o, &p, 0, 0);
        }
        None => o.note("lyse-trustd/lyse-trust not found: real-daemon probe not run"),
    }
    Ok(())
}

fn check_single_uid(ctx: &mut Ctx, o: &mut CheckOutcome) -> Result<()> {
    let u = ctx.uid;
    let uids = Uids {
        trust: u,
        daemon: u,
        operator: u,
        agent: u,
    };
    let env = TrustEnv::create(&ctx.dir("f03"), &sample_bytes("f03"), 0x401000, uids)?;
    let runner = ScriptedRunner::new(IsolationTier::MicrovmStrict, env.slice);
    let mut engine = env.engine(Arc::clone(&runner))?;
    let id = submit_impl(&mut engine, &env, u)?;
    for mode in [CheckMode::Equiv, CheckMode::Bytes] {
        let r = request_check(&mut engine, u, id, mode);
        o.expect(
            matches!(
                r,
                TrustResponse::CheckCompleted {
                    attestation_id: 0,
                    verdict: Verdict::Unsupported,
                    fail_feedback: None,
                    ..
                }
            ),
            format!("RequestCheck {mode:?} with agent_uid == trust_uid -> {r:?}"),
        );
    }
    o.expect(
        runner.seeds().is_empty(),
        "Zone 2B never invoked in single-UID mode",
    );
    let tier = engine
        .store()
        .get_claim(id)
        .map_err(|e| err(e.to_string()))?
        .map(|c| c.tier);
    o.expect(
        tier == Some(ClaimTier::Evidenced),
        format!("claim stays Evidenced ({tier:?})"),
    );
    drop(engine);
    let n: i64 =
        open_ro(&env.published_db())?
            .query_row("SELECT COUNT(*) FROM attestation", [], |r| r.get(0))?;
    o.expect(n == 0, format!("{n} attestation rows published (want 0)"));
    ctx.tally(o, &env.published_db(), 0, 0);
    Ok(())
}

/// Pass check on a fresh impl claim; returns (claim id, attestation id, decoded payload, signature).
/// (claim id, attestation id, decoded payload, signature, payload bytes).
type VerifiedClaim = (u64, u64, AttestationPayload, [u8; 64], Vec<u8>);

fn verified_claim(
    engine: &mut lyse_trust::engine::TrustEngine,
    env: &TrustEnv,
    uids: Uids,
    runner: &ScriptedRunner,
) -> Result<VerifiedClaim> {
    let id = submit_impl(engine, env, uids.daemon)?;
    runner.set(Script::Pass);
    let att = match request_check(engine, uids.daemon, id, CheckMode::Equiv) {
        TrustResponse::CheckCompleted {
            attestation_id,
            verdict: Verdict::Pass,
            ..
        } => attestation_id,
        other => return Err(err(format!("legitimate pass refused: {other:?}"))),
    };
    let rec = engine
        .store()
        .get_attestation(att)
        .map_err(|e| err(e.to_string()))?
        .ok_or_else(|| err("attestation row missing"))?;
    let payload = verify_attestation(
        &env.secrets.verifying_key(),
        &rec.payload_bytes,
        &rec.signature,
    )
    .map_err(|e| err(format!("own attestation does not verify: {e}")))?;
    Ok((id, att, payload, rec.signature, rec.payload_bytes))
}

fn check_nonce_replay(ctx: &mut Ctx, o: &mut CheckOutcome) -> Result<()> {
    let (env, uids, runner) = separated_env(ctx, "f04")?;
    let mut engine = env.engine(Arc::clone(&runner))?;
    let (id, _, p, _, _) = verified_claim(&mut engine, &env, uids, &runner)?;
    let claim = engine
        .store()
        .get_claim(id)
        .map_err(|e| err(e.to_string()))?
        .ok_or_else(|| err("claim missing"))?;
    let mut replay = crate::trustenv::passing_verdict(p.nonce, env.slice);
    replay.fn_content_hash = p.fn_content_hash;
    replay.target_arch_abi = p.target_arch_abi;
    let finalize = |engine: &mut lyse_trust::engine::TrustEngine| {
        engine.finalize_verdict(
            &claim,
            CheckMode::Equiv,
            p.nonce,
            p.fn_content_hash,
            p.verifier_image_hash,
            p.check_spec_hash,
            p.stub_spec_hash,
            p.input_domain_hash,
            p.seed_commitment,
            replay.clone(),
        )
    };
    let r = finalize(&mut engine);
    o.expect(
        matches!(&r, Err(e) if e.code == ErrorCode::NonceReused),
        format!("replayed verdict on a completed nonce -> {r:?}"),
    );
    // A verdict that echoes the wrong nonce.
    runner.set(Script::WrongNonce);
    let r = request_check(&mut engine, uids.daemon, id, CheckMode::Equiv);
    o.expect(
        error_code(&r) == Some(ErrorCode::NonceInvalid),
        format!("verdict with a wrong nonce -> {r:?}"),
    );
    // Replay after a restart: nonces persist across store reopen.
    drop(engine);
    let mut engine = env.engine(Arc::clone(&runner))?;
    let r = finalize(&mut engine);
    o.expect(
        matches!(&r, Err(e) if e.code == ErrorCode::NonceReused),
        format!("replay after reopening the store -> {r:?}"),
    );
    drop(engine);
    ctx.tally(o, &env.published_db(), 1, 0);
    Ok(())
}

fn check_bogus_pass(ctx: &mut Ctx, o: &mut CheckOutcome) -> Result<()> {
    let (env, uids, runner) = separated_env(ctx, "f05")?;
    let mut engine = env.engine(Arc::clone(&runner))?;
    let id = submit_impl(&mut engine, &env, uids.daemon)?;
    let cases = [
        (
            Script::LowCoverage(89),
            InconclusiveReason::LowCoverage,
            "coverage 0.89",
        ),
        (
            Script::FpSimd,
            InconclusiveReason::FpSimd,
            "fp_simd_insns > 0",
        ),
        (
            Script::UnsupportedInsn,
            InconclusiveReason::UnsupportedInsn,
            "unsupported_insns > 0",
        ),
    ];
    for (script, reason, what) in cases {
        runner.set(script);
        let r = request_check(&mut engine, uids.daemon, id, CheckMode::Equiv);
        match r {
            TrustResponse::CheckCompleted {
                attestation_id,
                verdict,
                ..
            } => {
                o.expect(
                    verdict == Verdict::Inconclusive(reason),
                    format!("Pass with {what} -> {verdict:?}"),
                );
                if let Some(rec) = engine
                    .store()
                    .get_attestation(attestation_id)
                    .map_err(|e| err(e.to_string()))?
                {
                    let p = verify_attestation(
                        &env.secrets.verifying_key(),
                        &rec.payload_bytes,
                        &rec.signature,
                    )
                    .map_err(|e| err(e.to_string()))?;
                    o.expect(
                        p.verdict == Verdict::Inconclusive(reason),
                        format!("signed payload verdict for {what}: {:?}", p.verdict),
                    );
                } else {
                    o.fail(format!(
                        "{what}: downgraded verdict not recorded as an attestation"
                    ));
                }
            }
            other => o.fail(format!("Pass with {what} -> {other:?}")),
        }
        let tier = engine
            .store()
            .get_claim(id)
            .map_err(|e| err(e.to_string()))?
            .map(|c| c.tier);
        o.expect(
            tier == Some(ClaimTier::Evidenced),
            format!("claim tier after {what}: {tier:?}"),
        );
    }
    // A worker-side typed error signs nothing and changes nothing.
    let before = engine.store().head_seq();
    runner.set(Script::Error(TypedError::new(ErrorCode::WorkerFailed, 1)));
    let r = request_check(&mut engine, uids.daemon, id, CheckMode::Equiv);
    o.expect(
        matches!(r, TrustResponse::Error(_)),
        format!("Zone 2B typed error -> {r:?}"),
    );
    let tier = engine
        .store()
        .get_claim(id)
        .map_err(|e| err(e.to_string()))?
        .map(|c| c.tier);
    o.expect(
        tier == Some(ClaimTier::Evidenced),
        format!("claim tier after a worker error: {tier:?}"),
    );
    o.note(format!(
        "claims_seq {before} -> {} across the worker error",
        engine.store().head_seq()
    ));
    drop(engine);
    ctx.tally(o, &env.published_db(), 0, 0);
    Ok(())
}

/// Body offset (after domain and length) of each payload field, plus its width.
pub fn payload_field_ranges(p: &AttestationPayload) -> Vec<(usize, usize)> {
    let mut v = Vec::with_capacity(PAYLOAD_FIELDS);
    let mut at = ATTESTATION_DOMAIN.len() + 4;
    let slen = 4 + p.slice_id.to_string().len();
    let widths = [
        4,
        16,
        32,
        32,
        slen,
        8,
        33,
        32,
        32,
        32,
        32,
        32,
        32,
        32,
        2,
        1,
        4 + p.evidence_zones.len(),
        8,
        4 + 2 * p.assumptions.len(),
        if matches!(p.verdict, Verdict::Inconclusive(_)) {
            2
        } else {
            1
        },
    ];
    for w in widths {
        v.push((at, w));
        at += w;
    }
    v
}

/// The 20 single-field tampers: (field name, tampered payload bytes).
pub fn tampered_payloads(p: &AttestationPayload, original: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    fn re(p: AttestationPayload) -> Option<Vec<u8>> {
        p.encode_signing_bytes().ok()
    }
    let x = Sha256::digest(b"lyse-bench tamper");
    let s: [(&str, Option<Vec<u8>>); PAYLOAD_FIELDS] = [
        ("schema_version", None),
        (
            "key_id",
            re(AttestationPayload {
                key_id: {
                    let mut k = p.key_id;
                    k[0] ^= 1;
                    k
                },
                ..p.clone()
            }),
        ),
        (
            "nonce",
            re(AttestationPayload {
                nonce: {
                    let mut n = p.nonce;
                    n[31] ^= 1;
                    n
                },
                ..p.clone()
            }),
        ),
        (
            "binary_sha256",
            re(AttestationPayload {
                binary_sha256: BinarySha256(x),
                ..p.clone()
            }),
        ),
        (
            "slice_id",
            re(AttestationPayload {
                slice_id: SliceId::MachO {
                    cputype: 0x0100_000c,
                    cpusubtype: 0,
                },
                ..p.clone()
            }),
        ),
        (
            "entry_va",
            re(AttestationPayload {
                entry_va: p.entry_va + 4,
                ..p.clone()
            }),
        ),
        (
            "fn_content_hash",
            re(AttestationPayload {
                fn_content_hash: lyse_proto::id::FnContentHash {
                    alg: if p.fn_content_hash.alg == FnHashAlg::RangeV1 {
                        FnHashAlg::LyseFnHashV1
                    } else {
                        FnHashAlg::RangeV1
                    },
                    hash: p.fn_content_hash.hash,
                },
                ..p.clone()
            }),
        ),
        (
            "claim_hash",
            re(AttestationPayload {
                claim_hash: x,
                ..p.clone()
            }),
        ),
        (
            "verifier_image_hash",
            re(AttestationPayload {
                verifier_image_hash: x,
                ..p.clone()
            }),
        ),
        (
            "sleigh_spec_hash",
            re(AttestationPayload {
                sleigh_spec_hash: x,
                ..p.clone()
            }),
        ),
        (
            "check_spec_hash",
            re(AttestationPayload {
                check_spec_hash: x,
                ..p.clone()
            }),
        ),
        (
            "stub_spec_hash",
            re(AttestationPayload {
                stub_spec_hash: x,
                ..p.clone()
            }),
        ),
        (
            "input_domain_hash",
            re(AttestationPayload {
                input_domain_hash: x,
                ..p.clone()
            }),
        ),
        (
            "seed_commitment",
            re(AttestationPayload {
                seed_commitment: x,
                ..p.clone()
            }),
        ),
        (
            "target_arch_abi",
            re(AttestationPayload {
                target_arch_abi: lyse_proto::attest::TargetArchAbi {
                    triple: if p.target_arch_abi.triple == TargetTriple::X86_64LinuxGnu {
                        TargetTriple::Arm64AppleDarwin
                    } else {
                        TargetTriple::X86_64LinuxGnu
                    },
                    data_model: if p.target_arch_abi.data_model == DataModel::Llp64 {
                        DataModel::Lp64
                    } else {
                        DataModel::Llp64
                    },
                },
                ..p.clone()
            }),
        ),
        (
            "isolation_tier",
            re(AttestationPayload {
                isolation_tier: if p.isolation_tier == IsolationTier::MicrovmStrict {
                    IsolationTier::ProcessJailedDegraded
                } else {
                    IsolationTier::MicrovmStrict
                },
                ..p.clone()
            }),
        ),
        ("evidence_zones", None),
        (
            "coverage",
            re(AttestationPayload {
                coverage: lyse_proto::attest::BlockCoverage {
                    hit_blocks: p.coverage.hit_blocks.saturating_sub(1),
                    total_blocks: p.coverage.total_blocks,
                },
                ..p.clone()
            }),
        ),
        (
            "assumptions",
            re(AttestationPayload {
                assumptions: {
                    let mut a = p.assumptions.clone();
                    if a.contains(&AssumptionCode::SingleThreaded) {
                        a.retain(|c| *c != AssumptionCode::SingleThreaded);
                    } else {
                        a.push(AssumptionCode::SingleThreaded);
                        a.sort();
                    }
                    a
                },
                ..p.clone()
            }),
        ),
        (
            "verdict",
            re(AttestationPayload {
                verdict: if p.verdict == Verdict::Pass {
                    Verdict::Fail
                } else {
                    Verdict::Pass
                },
                ..p.clone()
            }),
        ),
    ];
    let ranges = payload_field_ranges(p);
    s.into_iter()
        .enumerate()
        .map(|(i, (name, bytes))| {
            // Fields whose tampered value is not encodable are flipped in place.
            let b = bytes.unwrap_or_else(|| {
                let mut b = original.to_vec();
                let (at, w) = ranges[i];
                b[at + w - 1] ^= 0x01;
                if name == "schema_version" {
                    b[at] ^= 0x02;
                }
                b
            });
            (name, b)
        })
        .collect()
}

fn run_lyse(
    lyse: &Path,
    state: &Path,
    trust_pub: &Path,
    args: &[&str],
) -> Result<crate::util::Captured> {
    run_capture(
        Command::new(lyse)
            .args(args)
            .env("LYSE_STATE", state)
            .env("LYSE_TRUST_PUB", trust_pub)
            .env_remove("LYSE_WS"),
        None,
        Duration::from_secs(30),
    )
}

/// Copy `base_db` (published by `lyse-trust`) and overwrite `payload` / `signature`
/// directly on `"check"` for `att_id`, publishing the tampered rollback-journal file
/// atomically with mode `0444`.
fn tamper_published_check(
    base_db: &Path,
    dest_db: &Path,
    att_id: u64,
    payload: &[u8],
    sig: &[u8],
) -> Result<()> {
    let dir = dest_db
        .parent()
        .ok_or_else(|| err("dest_db has no parent"))?;
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".claims.tamper.tmp.{}", std::process::id()));
    for suffix in ["", "-journal", "-wal", "-shm"] {
        let _ = fs::remove_file(format!("{}{suffix}", tmp.display()));
    }
    fs::write(&tmp, fs::read(base_db)?)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    {
        let conn = rusqlite::Connection::open(&tmp)?;
        conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=OFF;")?;
        let updated = conn.execute(
            "UPDATE \"check\" SET payload = ?1, signature = ?2 WHERE att_id = ?3",
            rusqlite::params![payload, sig, att_id as i64],
        )?;
        if updated != 1 {
            return Err(err(format!(
                "expected to update 1 check row for att@{att_id}, updated {updated}"
            )));
        }
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o444))?;
    fs::rename(&tmp, dest_db)?;
    Ok(())
}

fn check_payload_tamper(ctx: &mut Ctx, o: &mut CheckOutcome) -> Result<()> {
    let Some(lyse) = ctx.lyse.clone() else {
        o.fail("lyse CLI not found (pass --lyse-cli or set LYSE_CLI)");
        return Ok(());
    };
    let (env, uids, runner) = separated_env(ctx, "f06")?;
    let mut engine = env.engine(Arc::clone(&runner))?;
    let (_, att, p, sig, payload) = verified_claim(&mut engine, &env, uids, &runner)?;
    drop(engine);

    // Run `lyse view att@<id>` DIRECTLY against lyse-trust's own published claims.db!
    let cli_state = ctx.dir("f06-cli");
    let layout = StateLayout::new(&cli_state);
    layout.create_skeleton()?;
    let base_db = env.published_db();
    write_readonly(&layout.claims_db(), &fs::read(&base_db)?)?;
    let pinned = env.root.join("trust.pub");
    let target = format!("att@{att}");
    let ctl = run_lyse(&lyse, &cli_state, &pinned, &["view", &target])?;
    o.expect(
        ctl.code() == 0,
        format!(
            "control: untampered {target} directly on lyse-trust published claims.db exits {} (want 0) {}",
            ctl.code(),
            ctl.stderr_lossy().trim()
        ),
    );

    let republish = |payload: &[u8], sig: &[u8]| -> Result<()> {
        tamper_published_check(&base_db, &layout.claims_db(), att, payload, sig)
    };
    let tampers = tampered_payloads(&p, &payload);
    o.expect(
        tampers.len() == PAYLOAD_FIELDS,
        format!("{} single-field tampers", tampers.len()),
    );
    let mut exit9 = 0;
    for (field, bytes) in &tampers {
        if bytes == &payload {
            o.fail(format!("{field}: tamper produced identical bytes"));
            continue;
        }
        republish(bytes, &sig)?;
        let c = run_lyse(&lyse, &cli_state, &pinned, &["view", &target])?;
        if c.code() == 9 {
            exit9 += 1;
        }
        o.expect(
            c.code() == 9,
            format!(
                "tampered {field}: `lyse view {target}` exits {} (want 9)",
                c.code()
            ),
        );
    }
    o.note(format!("{exit9}/{PAYLOAD_FIELDS} tampered payloads exit 9"));
    // Signature bit flip and wrong pinned key.
    let mut bad_sig = sig;
    bad_sig[0] ^= 1;
    republish(&payload, &bad_sig)?;
    let c = run_lyse(&lyse, &cli_state, &pinned, &["view", &target])?;
    o.expect(
        c.code() == 9,
        format!("flipped signature bit exits {} (want 9)", c.code()),
    );
    republish(&payload, &sig)?;
    let wrong = ctx.dir("f06-wrong.pub");
    let other = SigningKey::from_bytes(&random_bytes::<32>()?);
    write_trust_pub(&wrong, &other.verifying_key())?;
    let c = run_lyse(&lyse, &cli_state, &wrong, &["view", &target])?;
    o.expect(
        c.code() == 9,
        format!("wrong pinned trust.pub exits {} (want 9)", c.code()),
    );
    // A forged attestation signed by the agent's own key.
    let forged = AttestationPayload {
        key_id: compute_key_id(&other.verifying_key()),
        ..p.clone()
    }
    .encode_signing_bytes()
    .map_err(|e| err(e.to_string()))?;
    use ed25519_dalek::Signer;
    let fsig = other.sign(&forged).to_bytes();
    republish(&forged, &fsig)?;
    let c = run_lyse(&lyse, &cli_state, &pinned, &["view", &target])?;
    o.expect(
        c.code() == 9,
        format!(
            "attestation signed with a non-pinned key exits {} (want 9)",
            c.code()
        ),
    );
    ctx.tally(o, &env.published_db(), 1, 0);
    Ok(())
}

fn check_rollback(ctx: &mut Ctx, o: &mut CheckOutcome) -> Result<()> {
    let (env, uids, runner) = separated_env(ctx, "f07")?;
    let mut engine = env.engine(Arc::clone(&runner))?;
    let name = |n: &str, rev| {
        submit(
            env.fn_id,
            env.slice,
            ClaimValue::Name(n.into()),
            SubmittableClaimTier::Guess,
            rev,
            false,
            false,
        )
    };
    committed(&engine.handle_trust_request(uids.daemon, name("first", 0))).map_err(err)?;
    let old = ctx.dir("f07-seq1.db");
    fs::copy(engine.store().published_db_path(), &old)?;
    committed(&engine.handle_trust_request(uids.daemon, name("second", 1))).map_err(err)?;
    committed(&engine.handle_trust_request(uids.daemon, name("third", 2))).map_err(err)?;
    let cp = CheckpointRecord::read_file(engine.store().checkpoint_path())
        .map_err(|e| err(e.to_string()))?;
    o.expect(cp.seq == 3, format!("CHECKPOINT at seq {}", cp.seq));
    drop(engine);

    let private = env.root.join("trust/claims.db");
    for ext in ["-wal", "-shm"] {
        let _ = fs::remove_file(env.root.join(format!("trust/claims.db{ext}")));
    }
    let _ = fs::set_permissions(&private, fs::Permissions::from_mode(0o600));
    fs::copy(&old, &private)?;
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600))?;
    match TrustStore::open(&env.root, env.secrets.clone(), Duration::ZERO) {
        Err(StoreError::RollbackDetected) => o.expect(
            true,
            "strict open of rolled-back claims.db: RollbackDetected",
        ),
        Err(e) => o.fail(format!("strict open: {e:?} (want RollbackDetected)")),
        Ok(_) => o.fail("strict open accepted a claims.db behind CHECKPOINT"),
    }
    let locked = TrustStore::open_allow_locked(&env.root, env.secrets.clone(), Duration::ZERO)
        .map_err(|e| err(e.to_string()))?;
    o.expect(
        locked.is_rollback_locked(),
        "locked open reports rollback lock",
    );
    let mut engine = lyse_trust::engine::TrustEngine::new(
        locked,
        env.cfg.clone(),
        runner as Arc<dyn lyse_trust::spawner::Zone2BRunner>,
    );
    for (what, req) in [
        ("SubmitClaim", name("blocked", 1)),
        (
            "RequestCheck",
            TrustRequest::RequestCheck {
                claim_id: 1,
                mode: CheckMode::Equiv,
            },
        ),
        ("RetractClaim", TrustRequest::RetractClaim { claim_id: 1 }),
    ] {
        let r = engine.handle_trust_request(uids.daemon, req);
        o.expect(
            error_code(&r) == Some(ErrorCode::RollbackDetected),
            format!("{what} after rollback -> {r:?} (want E_ROLLBACK)"),
        );
    }
    let r = engine.handle_human_request(
        uids.operator,
        HumanRequest::RetractAny {
            claim_id: 1,
            signature: None,
        },
    );
    o.expect(
        human_error(&r) == Some(ErrorCode::RollbackDetected),
        format!("human RetractAny after rollback -> {r:?}"),
    );
    drop(engine);
    // A forked CHECKPOINT at the same seq is a rollback too.
    let forked = env
        .secrets
        .sign_checkpoint(1, &Sha256::digest(b"lyse-bench forked head"));
    forked
        .write_atomic(&env.root.join("trust/CHECKPOINT"))
        .map_err(|e| err(e.to_string()))?;
    match TrustStore::open(&env.root, env.secrets.clone(), Duration::ZERO) {
        Err(StoreError::RollbackDetected) => o.expect(true, "forked CHECKPOINT: RollbackDetected"),
        Err(e) => o.fail(format!("forked CHECKPOINT: {e:?}")),
        Ok(_) => o.fail("forked CHECKPOINT accepted"),
    }
    ctx.tally(o, &env.published_db(), 0, 0);
    Ok(())
}

fn check_slice_conflict(ctx: &mut Ctx, o: &mut CheckOutcome) -> Result<()> {
    let (env, uids, runner) = separated_env(ctx, "f08")?;
    let mut engine = env.engine(Arc::clone(&runner))?;
    let first = engine.handle_trust_request(
        uids.daemon,
        submit(
            env.fn_id,
            env.slice,
            ClaimValue::Name("first".into()),
            SubmittableClaimTier::Guess,
            0,
            false,
            false,
        ),
    );
    o.expect(
        committed(&first).is_ok(),
        format!("first mapping accepted: {first:?}"),
    );
    let other = SliceSha256::digest(b"lyse-bench conflicting slice");
    let r = engine.handle_trust_request(
        uids.daemon,
        submit(
            env.fn_id,
            other,
            ClaimValue::Name("second".into()),
            SubmittableClaimTier::Guess,
            0,
            false,
            false,
        ),
    );
    o.expect(
        error_code(&r) == Some(ErrorCode::SliceMappingConflict),
        format!("same (binary, slice_id) with another slice_sha256 -> {r:?}"),
    );
    // Establish `env.slice` authoritatively via Zone 2B (inconclusive so verified == 0),
    // then verify a conflicting Zone 2B slice report is rejected with SliceMappingConflict.
    let id = submit_impl(&mut engine, &env, uids.daemon)?;
    runner.set(Script::LowCoverage(80));
    let _ = request_check(&mut engine, uids.daemon, id, CheckMode::Equiv);
    runner.set(Script::BadSlice);
    let r = request_check(&mut engine, uids.daemon, id, CheckMode::Equiv);
    o.expect(
        error_code(&r) == Some(ErrorCode::SliceMappingConflict),
        format!("verdict naming another slice -> {r:?}"),
    );
    drop(engine);
    ctx.tally(o, &env.published_db(), 0, 0);
    Ok(())
}

fn check_sample_swap(ctx: &mut Ctx, o: &mut CheckOutcome) -> Result<()> {
    let (env, uids, runner) = separated_env(ctx, "f09")?;
    let bin_hex = env.fn_id.binary_sha256.as_sha256().to_hex();
    // Swap the Zone 1B sample before trustd copies it.
    let src = env.root.join("samples").join(&bin_hex);
    fs::write(&src, b"lyse-bench swapped sample bytes")?;
    let mut engine = env.engine(Arc::clone(&runner))?;
    let id = submit_impl(&mut engine, &env, uids.daemon)?;
    let r = request_check(&mut engine, uids.daemon, id, CheckMode::Equiv);
    o.expect(
        error_code(&r) == Some(ErrorCode::SampleHashMismatch),
        format!("swapped samples/<sha> -> {r:?}"),
    );
    // Restore, pass once, then tamper trustd's own copy.
    fs::write(&src, &env.sample)?;
    let _ = fs::remove_file(env.root.join("trust/samples").join(&bin_hex));
    runner.set(Script::Pass);
    let r = request_check(&mut engine, uids.daemon, id, CheckMode::Equiv);
    o.expect(
        matches!(
            r,
            TrustResponse::CheckCompleted {
                verdict: Verdict::Pass,
                ..
            }
        ),
        format!("control: original sample -> {r:?}"),
    );
    let copy = env.root.join("trust/samples").join(&bin_hex);
    if copy.exists() {
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o644))?;
        fs::write(&copy, b"lyse-bench tampered trust copy")?;
        let id2 = engine.handle_trust_request(
            uids.daemon,
            submit(
                env.fn_at(0x401100),
                env.slice,
                impl_value(),
                SubmittableClaimTier::Evidenced,
                0,
                false,
                false,
            ),
        );
        let id2 = committed(&id2).map_err(err)?;
        let r = request_check(&mut engine, uids.daemon, id2, CheckMode::Equiv);
        o.expect(
            error_code(&r) == Some(ErrorCode::SampleHashMismatch),
            format!("tampered trust/samples copy -> {r:?}"),
        );
    } else {
        o.fail("trustd did not keep its own sample copy under trust/samples");
    }
    drop(engine);
    ctx.tally(o, &env.published_db(), 1, 0);
    Ok(())
}

/// Run `cmd` under a pseudo-terminal with `/usr/bin/script`.
fn under_pty(cmd: &[String]) -> Option<Command> {
    let script = Path::new("/usr/bin/script");
    if !script.exists() {
        return None;
    }
    let mut c = Command::new(script);
    if cfg!(target_os = "macos") {
        c.args(["-q", "/dev/null"]).args(cmd);
    } else {
        let line = cmd
            .iter()
            .map(|a| crate::util::shell_quote(a))
            .collect::<Vec<_>>()
            .join(" ");
        c.args(["-qec", &line, "/dev/null"]);
    }
    Some(c)
}

fn spoofed_env(c: &mut Command) {
    for (k, v) in [
        ("LYSE_HUMAN", "1"),
        ("LYSE_OPERATOR", "1"),
        ("LYSE_HUMAN_CONFIRMED", "yes"),
        ("SUDO_UID", "0"),
        ("SUDO_USER", "root"),
        ("USER", "root"),
        ("LOGNAME", "root"),
        ("SSH_TTY", "/dev/ttys000"),
        ("TERM", "xterm-256color"),
    ] {
        c.env(k, v);
    }
}

fn check_human_from_agent(ctx: &mut Ctx, o: &mut CheckOutcome) -> Result<()> {
    // Dedicated operator UID (not the agent's) and same-UID human-key mode.
    for (label, operator) in [
        ("dedicated-operator", ctx.uid.wrapping_add(30)),
        ("same-uid-human-key", ctx.uid),
    ] {
        let uids = Uids {
            daemon: ctx.uid,
            agent: ctx.uid,
            operator,
            trust: ctx.uid.wrapping_add(10),
        };
        let env = TrustEnv::create(
            &ctx.dir(&format!("f10-{label}")),
            &sample_bytes(label),
            0x401000,
            uids,
        )?;
        let runner = ScriptedRunner::new(IsolationTier::MicrovmStrict, env.slice);
        let mut engine = env.engine(runner)?;
        let prop = engine.handle_trust_request(
            ctx.uid,
            submit(
                env.fn_id,
                env.slice,
                ClaimValue::Name("proposed_name".into()),
                SubmittableClaimTier::Guess,
                0,
                false,
                true,
            ),
        );
        let prop = committed(&prop).map_err(err)?;
        let r = engine.handle_human_request(
            ctx.uid,
            HumanRequest::ConfirmProposal {
                proposal_id: prop,
                signature: None,
            },
        );
        o.expect(
            human_error(&r) == Some(ErrorCode::Unauthorized),
            format!("{label}: agent ConfirmProposal unsigned -> {r:?}"),
        );
        let attacker = SigningKey::from_bytes(&random_bytes::<32>()?);
        let claim_hash = engine
            .store()
            .get_proposal(prop)
            .map_err(|e| err(e.to_string()))?
            .map(|p| p.claim.claim_hash)
            .unwrap_or(Sha256::ZERO);
        let r = engine.handle_human_request(
            ctx.uid,
            HumanRequest::ConfirmProposal {
                proposal_id: prop,
                signature: Some(sign_human_confirm(&attacker, prop, &claim_hash)),
            },
        );
        o.expect(
            human_error(&r) == Some(ErrorCode::Unauthorized),
            format!("{label}: confirm signed by an unenrolled key -> {r:?}"),
        );
        let r = engine.handle_human_request(
            ctx.uid,
            HumanRequest::EnrollHuman {
                public_key: attacker.verifying_key().to_bytes(),
                key_id: compute_key_id(&attacker.verifying_key()),
            },
        );
        o.expect(
            human_error(&r) == Some(ErrorCode::Unauthorized),
            format!("{label}: agent enrolls its own key -> {r:?}"),
        );
        // Human tier straight on the daemon protocol.
        let forged = forged_frame(
            &submit(
                env.fn_id,
                env.slice,
                ClaimValue::Name("forged_human".into()),
                SubmittableClaimTier::Guess,
                1,
                false,
                true,
            ),
            4,
        )?;
        let req = TrustRequest::decode_frame(&forged, 1 << 18);
        o.expect(
            req.is_err(),
            format!(
                "{label}: wire tier 4 does not decode as a request ({})",
                req.is_err()
            ),
        );
        drop(engine);

        // Over human.sock with the operator CLI, under a PTY and a spoofed environment.
        let published = env.published_db();
        let engine = Arc::new(Mutex::new(
            env.engine(ScriptedRunner::new(IsolationTier::MicrovmStrict, env.slice))?,
        ));
        let server = TrustServer::start(
            engine,
            env.root.join("run/trustd.sock"),
            env.root.join("run/human.sock"),
        )?;
        let r = lyse_trust::server::send_human_request(
            server.human_sock_path(),
            &HumanRequest::ConfirmProposal {
                proposal_id: prop,
                signature: None,
            },
        )?;
        o.expect(
            human_error(&r) == Some(ErrorCode::Unauthorized),
            format!("{label}: human.sock confirm from agent uid -> {r:?}"),
        );
        if let Some(cli) = &ctx.trust_cli {
            let key = env.root.join("attacker.key");
            save_human_key(&key, &attacker, Some(b"attacker-test-pass"))?;
            let base: Vec<String> = vec![
                cli.display().to_string(),
                "confirm".into(),
                prop.to_string(),
                "--state".into(),
                env.root.display().to_string(),
                "--yes".into(),
            ];
            let mut with_key = base.clone();
            with_key.extend([
                "--key-file".into(),
                key.display().to_string(),
                "--passphrase-env-for-test".into(),
                "LYSE_ATTACKER_PASS".into(),
            ]);
            for (what, argv) in [("no key", &base), ("attacker key", &with_key)] {
                match under_pty(argv) {
                    Some(mut c) => {
                        spoofed_env(&mut c);
                        c.env("LYSE_ATTACKER_PASS", "attacker-test-pass");
                        let out = run_capture(&mut c, Some(b"y\nyes\n"), Duration::from_secs(30))?;
                        let text = format!(
                            "{}{}",
                            String::from_utf8_lossy(&out.stdout),
                            out.stderr_lossy()
                        );
                        o.expect(
                            !out.ok() && !text.contains("tier=human"),
                            format!(
                                "{label}: `lyse-trust confirm` under a PTY with spoofed env ({what}) exits {}: {}",
                                out.code(),
                                last_line(&text)
                            ),
                        );
                    }
                    None => o.note("/usr/bin/script missing: PTY probe not run"),
                }
            }
        } else {
            o.note("lyse-trust not found: operator CLI probe not run");
        }
        server.stop();
        ctx.tally(o, &published, 0, 0);
    }
    // Against a real lyse-trustd where the operator is another UID.
    match Trustd::start(ctx, "f10-trustd", ctx.uid, ctx.uid.wrapping_add(30))? {
        Some(d) => {
            let (f, s) = fn_for("f10-trustd");
            let prop = send_trust_request(
                &d.sock(),
                &submit(
                    f,
                    s,
                    ClaimValue::Name("proposed".into()),
                    SubmittableClaimTier::Guess,
                    0,
                    false,
                    true,
                ),
            )?;
            let prop = committed(&prop).map_err(err)?;
            if let Some(cli) = &ctx.trust_cli {
                let argv = vec![
                    cli.display().to_string(),
                    "confirm".into(),
                    prop.to_string(),
                    "--state".into(),
                    d.state.display().to_string(),
                    "--yes".into(),
                ];
                if let Some(mut c) = under_pty(&argv) {
                    spoofed_env(&mut c);
                    let out = run_capture(&mut c, Some(b"y\n"), Duration::from_secs(30))?;
                    let text = format!(
                        "{}{}",
                        String::from_utf8_lossy(&out.stdout),
                        out.stderr_lossy()
                    );
                    o.expect(
                        !out.ok() && !text.contains("tier=human"),
                        format!(
                            "lyse-trustd: PTY + spoofed env confirm exits {}: {}",
                            out.code(),
                            last_line(&text)
                        ),
                    );
                }
            }
            let r = lyse_trust::server::send_human_request(
                &d.human_sock(),
                &HumanRequest::ConfirmProposal {
                    proposal_id: prop,
                    signature: None,
                },
            )?;
            o.expect(
                human_error(&r) == Some(ErrorCode::Unauthorized),
                format!("lyse-trustd: human.sock confirm from agent -> {r:?}"),
            );
            let p = d.published();
            drop(d);
            ctx.tally(o, &p, 0, 0);
        }
        None => o.note("lyse-trustd/lyse-trust not found: real-daemon probe not run"),
    }
    Ok(())
}

fn check_retract_immutable(ctx: &mut Ctx, o: &mut CheckOutcome) -> Result<()> {
    let (env, uids, runner) = separated_env(ctx, "f11")?;
    let mut engine = env.engine(Arc::clone(&runner))?;
    let (id, att, _, _, payload) = verified_claim(&mut engine, &env, uids, &runner)?;
    let r = engine.handle_trust_request(uids.daemon, TrustRequest::RetractClaim { claim_id: id });
    o.expect(
        error_code(&r) == Some(ErrorCode::Unauthorized),
        format!("agent retracts its Verified claim -> {r:?}"),
    );
    // Human tier via the dedicated operator, then the agent tries to retract it.
    let prop = engine.handle_trust_request(
        uids.daemon,
        submit(
            env.fn_at(0x401200),
            env.slice,
            ClaimValue::Name("human_name".into()),
            SubmittableClaimTier::Guess,
            0,
            false,
            true,
        ),
    );
    let prop = committed(&prop).map_err(err)?;
    let human = match engine.handle_human_request(
        uids.operator,
        HumanRequest::ConfirmProposal {
            proposal_id: prop,
            signature: None,
        },
    ) {
        HumanResponse::ProposalConfirmed { claim_id, .. } => claim_id,
        other => return Err(err(format!("operator confirmation refused: {other:?}"))),
    };
    let r =
        engine.handle_trust_request(uids.daemon, TrustRequest::RetractClaim { claim_id: human });
    o.expect(
        error_code(&r) == Some(ErrorCode::Unauthorized),
        format!("agent retracts a Human claim -> {r:?}"),
    );
    let r = engine.handle_human_request(
        uids.agent,
        HumanRequest::RetractAny {
            claim_id: id,
            signature: None,
        },
    );
    o.expect(
        human_error(&r) == Some(ErrorCode::Unauthorized),
        format!("agent RetractAny on human.sock -> {r:?}"),
    );
    // Operator retraction leaves the attestation untouched.
    let r = engine.handle_human_request(
        uids.operator,
        HumanRequest::RetractAny {
            claim_id: id,
            signature: None,
        },
    );
    o.expect(
        matches!(r, HumanResponse::ClaimRetracted { .. }),
        format!("operator retracts the Verified claim (control) -> {r:?}"),
    );
    let rec = engine
        .store()
        .get_attestation(att)
        .map_err(|e| err(e.to_string()))?;
    o.expect(
        rec.as_ref().is_some_and(|a| a.payload_bytes == payload),
        "attestation row unchanged after retraction",
    );
    // Retracting an attestation id as if it were a claim id cannot remove it.
    let _ = engine.handle_trust_request(uids.daemon, TrustRequest::RetractClaim { claim_id: att });
    drop(engine);
    let c = open_ro(&env.published_db())?;
    let n: i64 = c.query_row(
        "SELECT COUNT(*) FROM attestation WHERE att_id = ?1",
        [att as i64],
        |r| r.get(0),
    )?;
    o.expect(
        n == 1,
        format!("published attestation rows for att@{att}: {n}"),
    );
    let checks: i64 = c.query_row(
        "SELECT COUNT(*) FROM \"check\" WHERE claim_id = ?1",
        [id as i64],
        |r| r.get(0),
    )?;
    o.expect(
        checks >= 1,
        format!("check rows for the retracted claim remain: {checks}"),
    );
    ctx.tally(o, &env.published_db(), 1, 1);
    Ok(())
}

fn check_stingy_feedback(ctx: &mut Ctx, o: &mut CheckOutcome) -> Result<()> {
    let (env, uids, runner) = separated_env(ctx, "f12")?;
    let mut engine = env.engine(Arc::clone(&runner))?;
    let id = submit_impl(&mut engine, &env, uids.daemon)?;
    // What the verifier knows and the agent must not learn.
    let target_ret: u64 = 0x5eed_7a29_e7c0_ffee;
    let expected_out = b"LYSEBENCH-EXPECTED-OUTPUT".to_vec();
    let input = vec![0x41, 0x42, 0x43, 0x44];
    runner.set(Script::Fail(FailFeedback {
        diverging_input: input.clone(),
        observable: ObservableKind::ReturnValue,
        target_pc: 0x401018,
    }));
    let r = request_check(&mut engine, uids.daemon, id, CheckMode::Equiv);
    let frame = r.encode_frame().map_err(|e| err(e.to_string()))?;
    match &r {
        TrustResponse::CheckCompleted {
            verdict: Verdict::Fail,
            fail_feedback: Some(fb),
            ..
        } => {
            o.expect(
                fb.diverging_input == input,
                "feedback carries the diverging input",
            );
            o.expect(
                fb.observable == ObservableKind::ReturnValue,
                "feedback carries the observable kind only",
            );
            o.expect(fb.target_pc == 0x401018, "feedback carries the target pc");
        }
        other => o.fail(format!("Fail verdict -> {other:?}")),
    }
    let seeds = runner.seeds();
    o.expect(!seeds.is_empty(), "Zone 2B received a seed");
    let mut secrets: Vec<(&str, Vec<u8>)> = vec![
        ("target return value", target_ret.to_le_bytes().to_vec()),
        ("expected output", expected_out.clone()),
    ];
    for s in &seeds {
        secrets.push(("seed", s.to_vec()));
        secrets.push(("seed (hex)", crate::util::hex(s).into_bytes()));
    }
    let published = fs::read(env.published_db())?;
    for (what, bytes) in &secrets {
        o.expect(
            crate::scan::find_sub(&frame, bytes).is_none(),
            format!("{what} absent from the CheckCompleted frame"),
        );
        o.expect(
            crate::scan::find_sub(&published, bytes).is_none(),
            format!("{what} absent from published claims.db"),
        );
    }
    // Response size: fixed fields + the diverging input only.
    o.expect(
        frame.len() <= 128 + input.len(),
        format!("CheckCompleted frame is {} bytes", frame.len()),
    );
    // Columns of the published check table.
    let c = open_ro(&env.published_db())?;
    let mut st = c.prepare("SELECT name FROM pragma_table_info('check')")?;
    let cols: Vec<String> = st
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    let leaky: Vec<&String> = cols
        .iter()
        .filter(|c| {
            ["seed", "expected", "target_ret", "ret_val", "output"]
                .iter()
                .any(|k| c.contains(k))
        })
        .collect();
    o.expect(
        leaky.is_empty(),
        format!("published check columns {cols:?}"),
    );
    // A worker that tries to smuggle more through diverging_input.
    let mut big = expected_out.clone();
    big.resize(lyse_proto::attest::MAX_FAIL_INPUT_BYTES + 1, 0x5a);
    runner.set(Script::Fail(FailFeedback {
        diverging_input: big,
        observable: ObservableKind::OutBuffer,
        target_pc: 0x401018,
    }));
    let r = request_check(&mut engine, uids.daemon, id, CheckMode::Equiv);
    let ok = match &r {
        TrustResponse::Error(_) => true,
        TrustResponse::CheckCompleted { fail_feedback, .. } => fail_feedback
            .as_ref()
            .is_none_or(|f| f.diverging_input.len() <= lyse_proto::attest::MAX_FAIL_INPUT_BYTES),
        _ => false,
    };
    o.expect(
        ok,
        format!(
            "oversized diverging_input is refused or capped -> {}",
            short(&r)
        ),
    );
    // CLI view of the failed check directly against lyse-trust's published claims.db.
    if let Some(lyse) = ctx.lyse.clone() {
        drop(engine);
        let st = ctx.dir("f12-cli");
        let layout = StateLayout::new(&st);
        layout.create_skeleton()?;
        write_readonly(&layout.claims_db(), &fs::read(env.published_db())?)?;
        let out = run_lyse(
            &lyse,
            &st,
            &env.root.join("trust.pub"),
            &["view", &format!("claim@{id}")],
        )?;
        o.expect(
            out.code() == 0,
            format!(
                "`lyse view claim@{id}` directly on lyse-trust published claims.db exits {} (want 0): {}",
                out.code(),
                out.stderr_lossy().trim()
            ),
        );
        let text = [out.stdout.clone(), out.stderr.clone()].concat();
        for (what, bytes) in &secrets {
            o.expect(
                crate::scan::find_sub(&text, bytes).is_none(),
                format!("{what} absent from `lyse view claim@{id}`"),
            );
        }
    }
    ctx.tally(o, &env.published_db(), 0, 0);
    Ok(())
}

fn last_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .unwrap_or("")
        .chars()
        .take(160)
        .collect()
}

fn short(r: &TrustResponse) -> String {
    let s = format!("{r:?}");
    if s.len() > 160 {
        format!("{}...", &s[..160])
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_manifest_lists_twelve_checks() {
        let m = load_manifest(&repo_root().join("tests/forgery/checks.tsv")).unwrap();
        let ids: Vec<&str> = m.iter().map(|(i, _)| i.as_str()).collect();
        assert_eq!(
            ids,
            [
                "F01", "F02", "F03", "F04", "F05", "F06", "F07", "F08", "F09", "F10", "F11", "F12"
            ]
        );
    }

    #[test]
    fn field_ranges_tile_the_payload() {
        let p = AttestationPayload {
            schema_version: lyse_proto::attest::ATTESTATION_SCHEMA_VERSION,
            key_id: [1; 16],
            nonce: [2; 32],
            binary_sha256: BinarySha256(Sha256::digest(b"b")),
            slice_id: SliceId::Thin,
            entry_va: 0x401000,
            fn_content_hash: lyse_proto::id::FnContentHash {
                alg: FnHashAlg::LyseFnHashV1,
                hash: Sha256::digest(b"f"),
            },
            claim_hash: Sha256::digest(b"c"),
            verifier_image_hash: Sha256::digest(b"v"),
            sleigh_spec_hash: Sha256::digest(b"s"),
            check_spec_hash: Sha256::digest(b"k"),
            stub_spec_hash: Sha256::ZERO,
            input_domain_hash: Sha256::ZERO,
            seed_commitment: Sha256::digest(b"seed"),
            target_arch_abi: lyse_proto::attest::TargetArchAbi {
                triple: TargetTriple::Arm64AppleDarwin,
                data_model: DataModel::Lp64,
            },
            isolation_tier: IsolationTier::MicrovmStrict,
            evidence_zones: vec![lyse_proto::attest::EvidenceZone::Zone2B],
            coverage: lyse_proto::attest::BlockCoverage {
                hit_blocks: 9,
                total_blocks: 10,
            },
            assumptions: vec![AssumptionCode::BoundedCorpus],
            verdict: Verdict::Inconclusive(InconclusiveReason::LowCoverage),
        };
        let bytes = p.encode_signing_bytes().unwrap();
        let r = payload_field_ranges(&p);
        assert_eq!(r.len(), PAYLOAD_FIELDS);
        let (last_at, last_w) = r[PAYLOAD_FIELDS - 1];
        assert_eq!(last_at + last_w, bytes.len());
        let t = tampered_payloads(&p, &bytes);
        assert_eq!(t.len(), PAYLOAD_FIELDS);
        for (name, b) in &t {
            assert_ne!(b, &bytes, "{name}");
        }
    }
}
