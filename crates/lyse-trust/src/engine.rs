#![forbid(unsafe_code)]

//! Zone 1A policy engine (`TrustEngine`): enforces authority separation
//! (INV-AUTH-1..3), UID-separation gating (INV-TIER-2, INV-TIER-3),
//! claim grammar & immutability (INV-CLM-1, INV-CLM-2), idempotency (INV-ID-4),
//! slice mapping consistency (INV-ID-1), and the Zone 2B launch & attestation
//! sequence (§5.6, INV-2B-1..4, INV-ATT-1..5).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use lyse_proto::attest::{
    ATTESTATION_SCHEMA_VERSION, AssumptionCode, AttestationPayload, CheckMode, EquivMetrics,
    EquivPolicy, EvidenceZone, InconclusiveReason, IsolationTier, ObservableKind, Verdict,
    compute_check_spec_hash, compute_seed_commitment, derive_check_seed, validate_equiv_verdict,
};
use lyse_proto::claim::{ClaimKind, ClaimTier, ClaimValue};
use lyse_proto::hash::hex_encode;
use lyse_proto::id::{FnContentHash, FnHashAlg, Sha256};
use lyse_proto::wire::{
    ErrorCode, HumanRequest, HumanResponse, SubmitClaimRequest, TransferClaimsRequest,
    TrustRequest, TrustResponse, TypedError, TypedVerdict, WorkerRequest,
};

use crate::crypto::{
    compute_key_id, copy_opaque_and_hash, is_uid_in_lyse_users, random_bytes, sha256_file,
    verify_human_confirm, verify_human_retract,
};
use crate::spawner::{Zone2BCheckInput, Zone2BRunner};
use crate::store::{DEFAULT_PUBLISH_INTERVAL, NewClaimParams, StoreError, StoredClaim, TrustStore};

/// Default rate limit for Zone 2B checks per workspace per hour (§7.5).
pub const DEFAULT_MAX_CHECKS_PER_HOUR: u32 = 60;

/// Default rate-limit window (1 hour in milliseconds).
pub const DEFAULT_RATE_LIMIT_WINDOW_MS: u64 = 3_600_000;

/// Default maximum sample size accepted for opaque copying (2 GiB, §3.6).
pub const DEFAULT_MAX_SAMPLE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Configuration for [`TrustEngine`].
#[derive(Debug, Clone)]
pub struct TrustConfig {
    /// Root state directory (`$LYSE_STATE`).
    pub state_dir: PathBuf,
    /// Path to pinned host public key (default `/etc/lyse/trust.pub`).
    pub trust_pub_path: PathBuf,
    /// Directory where Zone 1B stores immutable samples (`<state>/samples`).
    pub samples_src_dir: PathBuf,
    /// Path to trusted Linux guest kernel inside `<state>/trust/`.
    pub kernel_path: PathBuf,
    /// Path to trusted Zone 2B verifier image inside `<state>/trust/`.
    pub verifier_image_path: PathBuf,
    /// Dedicated directory for per-check Zone 2B Unix sockets (`<state>/trust-v2b`),
    /// outside `<state>/trust/` (`0700`) so `lyse-verify` can traverse it (`0750`).
    pub v2b_sock_dir: PathBuf,
    /// Pinned SLEIGH specification hash recorded in the verifier image manifest (§7.1).
    pub sleigh_spec_hash: Sha256,
    /// OS UID under which `lyse-trustd` runs (`lyse-trust`).
    pub trust_uid: u32,
    /// OS UID of `lysed` (`lyse-daemon`) permitted to connect to `trustd.sock` (INV-AUTH-1).
    pub daemon_uid: u32,
    /// OS UID of the human operator for dedicated-UID confirmation on `human.sock` (INV-AUTH-3).
    pub operator_uid: u32,
    /// Primary OS UID of the agent user (retained for single-agent callers).
    pub agent_uid: u32,
    /// Full set of known agent UIDs (`lyse-users`) checked by `has_dedicated_operator_uid` (S14).
    pub agent_uids: Vec<u32>,
    /// Also check host `lyse-users` group membership via `getgrnam_r`/`getpwuid_r` (S14).
    pub check_lyse_users_group: bool,
    /// Target OS UID (`lyse-verify`) used by `lyse-trust-spawner` to run Zone 2B `lyse-vmm` (S8).
    pub verify_uid: Option<u32>,
    /// Target OS GID (`lyse-verify`) applied to `trust-v2b/` and per-check sockets (S15).
    pub verify_gid: Option<u32>,
    /// Verification policy constants (`min_block_coverage_bps = 9000`, `min_corpus_cases = 1024`).
    pub equiv_policy: EquivPolicy,
    /// Check rate limit per workspace per hour (default 60).
    pub max_checks_per_workspace_per_hour: u32,
    /// Rate-limit sliding window duration in ms (default 3_600_000).
    pub rate_limit_window_ms: u64,
    /// Maximum sample bytes accepted for opaque copy (default 2 GiB).
    pub max_sample_bytes: u64,
    /// Minimum interval between published `claims.db` snapshots (default 50 ms).
    pub publish_min_interval: Duration,
    /// Wall-clock timeout for one Zone 2B check.
    pub check_timeout: Duration,
    /// Whether to flush `trust-pub/claims.db` synchronously after every commit (INV-GEN-3).
    pub publish_immediately_on_commit: bool,
    /// Test-only override of INV-TIER-3 for rootless evaluation stacks: sign checks on a
    /// single-UID install. Honored only when [`LOCAL_VERIFY_TEST_ENABLED`] is true AND the
    /// runner is a [`Zone2BRunner::permits_single_uid_for_test`] runner whose tier is
    /// `process-jailed-degraded`, so every such attestation shows as `verified(degraded)`
    /// (INV-TIER-2). Ignored in release builds without the `local-verify-test` feature.
    pub allow_single_uid_for_test: bool,
}

impl TrustConfig {
    /// Construct a default configuration rooted at `state_dir` with explicit role UIDs.
    pub fn with_uids(
        state_dir: PathBuf,
        trust_uid: u32,
        daemon_uid: u32,
        operator_uid: u32,
        agent_uid: u32,
    ) -> Self {
        let trust_dir = state_dir.join("trust");
        let v2b_sock_dir = state_dir.join("trust-v2b");
        Self {
            trust_pub_path: state_dir.join("trust.pub"),
            samples_src_dir: state_dir.join("samples"),
            kernel_path: trust_dir.join("vmlinux"),
            verifier_image_path: trust_dir.join("verifier.img"),
            v2b_sock_dir,
            sleigh_spec_hash: Sha256::digest(b"lyse-sleigh-specs-v1"),
            state_dir,
            trust_uid,
            daemon_uid,
            operator_uid,
            agent_uid,
            agent_uids: vec![agent_uid],
            check_lyse_users_group: true,
            verify_uid: None,
            verify_gid: None,
            equiv_policy: EquivPolicy::default(),
            max_checks_per_workspace_per_hour: DEFAULT_MAX_CHECKS_PER_HOUR,
            rate_limit_window_ms: DEFAULT_RATE_LIMIT_WINDOW_MS,
            max_sample_bytes: DEFAULT_MAX_SAMPLE_BYTES,
            publish_min_interval: DEFAULT_PUBLISH_INTERVAL,
            check_timeout: Duration::from_secs(60),
            publish_immediately_on_commit: true,
            allow_single_uid_for_test: false,
        }
    }

    /// Replace the configured agent UID list (S14).
    pub fn with_agent_uids(mut self, uids: Vec<u32>) -> Self {
        if let Some(&first) = uids.first() {
            self.agent_uid = first;
        }
        self.agent_uids = uids;
        self
    }

    /// True if `uid` matches any configured agent UID or belongs to the host `lyse-users` group.
    pub fn is_agent_uid(&self, uid: u32) -> bool {
        if uid == self.agent_uid || self.agent_uids.contains(&uid) {
            return true;
        }
        self.check_lyse_users_group && is_uid_in_lyse_users(uid)
    }

    /// True when UID separation holds between all agent UIDs and `lyse-trust` (INV-TIER-3).
    pub fn has_uid_separation(&self) -> bool {
        !self.is_agent_uid(self.trust_uid)
    }

    /// True when the operator UID is dedicated and distinct from EVERY UID in `lyse-users`
    /// (both configured `agent_uids` and host `lyse-users` group members, INV-AUTH-3, S14).
    pub fn has_dedicated_operator_uid(&self) -> bool {
        !self.is_agent_uid(self.operator_uid)
    }

    /// True when `verify_uid` is explicitly configured and distinct from `trust_uid` (INV-TIER-2, S8).
    pub const fn has_verify_uid_separation(&self) -> bool {
        matches!(self.verify_uid, Some(vuid) if vuid != self.trust_uid)
    }
}

/// True when this build carries the test-only local Zone 2B runner
/// (`LocalProcessZone2BRunner`) and honors `--allow-single-uid-for-test`: unit tests, debug
/// builds, and release builds with the `local-verify-test` feature. Production release
/// builds (Nix `mkHostCrate`, no features) have neither.
pub const LOCAL_VERIFY_TEST_ENABLED: bool =
    cfg!(any(test, debug_assertions, feature = "local-verify-test"));

/// `lyse-trustd` refuses a `--trust-uid` that is not the UID it runs as.
///
/// `trust_uid` decides INV-TIER-3 (`has_uid_separation`). The daemon cannot run as any UID
/// but its own, so a different value can only make a single-UID install claim a separation
/// it does not have, and sign attestations whose key the agent can read.
pub fn check_trust_uid(claimed: Option<u32>, effective_uid: u32) -> Result<u32, String> {
    match claimed {
        None => Ok(effective_uid),
        Some(uid) if uid == effective_uid => Ok(uid),
        Some(uid) => Err(format!(
            "E_INVALID_REQUEST: --trust-uid {uid} does not match the effective UID {effective_uid} \
             of lyse-trustd; run lyse-trustd as the lyse-trust user instead (INV-TIER-3)"
        )),
    }
}

/// The test-only Zone 2B flags of `lyse-trustd`, as parsed. Every build parses them so a
/// release build can refuse them with a clear error instead of an unknown-argument error.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalVerifyFlags {
    /// `--zone2b <mode>`; only `local-process` exists.
    pub zone2b: Option<String>,
    /// `--w-verify <path>`.
    pub w_verify: Option<PathBuf>,
    /// `--sleigh-dir <path>`.
    pub sleigh_dir: Option<PathBuf>,
    /// `--zone2b-jail <path>`: `lyse-jail`, used on Linux only.
    pub zone2b_jail: Option<PathBuf>,
    /// `--clang <path>` (else `$LYSE_VERIFY_CLANG`): the C compiler `w-verify` runs for
    /// `impl` claims.
    pub clang: Option<PathBuf>,
    /// `--lld <path>` (else `$LYSE_VERIFY_LLD`): the ELF linker made visible to `w-verify`.
    pub lld: Option<PathBuf>,
    /// `--allow-single-uid-for-test`.
    pub allow_single_uid_for_test: bool,
}

/// A validated `--zone2b local-process` setup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalVerifySetup {
    pub w_verify: PathBuf,
    pub sleigh_dir: PathBuf,
    pub zone2b_jail: Option<PathBuf>,
    pub clang: Option<PathBuf>,
    pub lld: Option<PathBuf>,
    pub allow_single_uid_for_test: bool,
}

/// Why the test-only Zone 2B flags were refused. Each message starts with a stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalVerifyFlagError {
    /// The flag exists only in test, debug, and `local-verify-test` builds.
    NotCompiled(&'static str),
    /// `--zone2b` names an unknown runner.
    UnknownZone2B(String),
    /// `--allow-single-uid-for-test` without `--zone2b local-process`.
    SingleUidNeedsLocalProcess,
    /// `--w-verify`, `--sleigh-dir`, `--zone2b-jail`, `--clang`, or `--lld` without
    /// `--zone2b local-process`.
    NeedsLocalProcess(&'static str),
    /// `--zone2b local-process` without this required flag.
    Missing(&'static str),
    /// `--zone2b local-process` together with `--spawner-bin`.
    ConflictsWithSpawner,
}

impl std::fmt::Display for LocalVerifyFlagError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotCompiled(flag) => write!(
                f,
                "E_UNSUPPORTED: {flag} is a test-only Zone 2B option that this release build \
                 does not contain (build lyse-trust with --features local-verify-test); \
                 refusing to start (INV-TIER-2, INV-TIER-3)"
            ),
            Self::UnknownZone2B(v) => write!(
                f,
                "E_INVALID_REQUEST: unknown --zone2b {v:?}; the only test runner is local-process"
            ),
            Self::SingleUidNeedsLocalProcess => f.write_str(
                "E_INVALID_REQUEST: --allow-single-uid-for-test requires --zone2b local-process; \
                 single-UID installs never sign otherwise (INV-TIER-3)",
            ),
            Self::NeedsLocalProcess(flag) => {
                write!(
                    f,
                    "E_INVALID_REQUEST: {flag} requires --zone2b local-process"
                )
            }
            Self::Missing(flag) => {
                write!(
                    f,
                    "E_INVALID_REQUEST: --zone2b local-process requires {flag}"
                )
            }
            Self::ConflictsWithSpawner => f.write_str(
                "E_INVALID_REQUEST: --zone2b local-process cannot be combined with --spawner-bin",
            ),
        }
    }
}

impl std::error::Error for LocalVerifyFlagError {}

/// Validate the test-only Zone 2B flags. `compiled` is [`LOCAL_VERIFY_TEST_ENABLED`] in the
/// daemon; tests pass `false` to check what a production release build does.
pub fn validate_local_verify_flags(
    flags: &LocalVerifyFlags,
    compiled: bool,
    spawner_given: bool,
) -> Result<Option<LocalVerifySetup>, LocalVerifyFlagError> {
    if !compiled {
        if flags.zone2b.is_some() {
            return Err(LocalVerifyFlagError::NotCompiled("--zone2b"));
        }
        if flags.allow_single_uid_for_test {
            return Err(LocalVerifyFlagError::NotCompiled(
                "--allow-single-uid-for-test",
            ));
        }
        for (given, flag) in [
            (flags.w_verify.is_some(), "--w-verify"),
            (flags.sleigh_dir.is_some(), "--sleigh-dir"),
            (flags.zone2b_jail.is_some(), "--zone2b-jail"),
            (flags.clang.is_some(), "--clang"),
            (flags.lld.is_some(), "--lld"),
        ] {
            if given {
                return Err(LocalVerifyFlagError::NotCompiled(flag));
            }
        }
        return Ok(None);
    }
    match flags.zone2b.as_deref() {
        None => {
            if flags.allow_single_uid_for_test {
                return Err(LocalVerifyFlagError::SingleUidNeedsLocalProcess);
            }
            for (given, flag) in [
                (flags.w_verify.is_some(), "--w-verify"),
                (flags.sleigh_dir.is_some(), "--sleigh-dir"),
                (flags.zone2b_jail.is_some(), "--zone2b-jail"),
                (flags.clang.is_some(), "--clang"),
                (flags.lld.is_some(), "--lld"),
            ] {
                if given {
                    return Err(LocalVerifyFlagError::NeedsLocalProcess(flag));
                }
            }
            Ok(None)
        }
        Some("local-process") => {
            if spawner_given {
                return Err(LocalVerifyFlagError::ConflictsWithSpawner);
            }
            let w_verify = flags
                .w_verify
                .clone()
                .ok_or(LocalVerifyFlagError::Missing("--w-verify"))?;
            let sleigh_dir = flags
                .sleigh_dir
                .clone()
                .ok_or(LocalVerifyFlagError::Missing("--sleigh-dir"))?;
            Ok(Some(LocalVerifySetup {
                w_verify,
                sleigh_dir,
                zone2b_jail: flags.zone2b_jail.clone(),
                clang: flags.clang.clone(),
                lld: flags.lld.clone(),
                allow_single_uid_for_test: flags.allow_single_uid_for_test,
            }))
        }
        Some(other) => Err(LocalVerifyFlagError::UnknownZone2B(other.to_string())),
    }
}

/// Core Zone 1A request processor.
pub struct TrustEngine {
    store: TrustStore,
    config: TrustConfig,
    runner: Arc<dyn Zone2BRunner>,
}

impl TrustEngine {
    pub fn new(store: TrustStore, config: TrustConfig, runner: Arc<dyn Zone2BRunner>) -> Self {
        Self {
            store,
            config,
            runner,
        }
    }

    pub fn store(&self) -> &TrustStore {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut TrustStore {
        &mut self.store
    }

    pub fn config(&self) -> &TrustConfig {
        &self.config
    }

    pub fn config_mut(&mut self) -> &mut TrustConfig {
        &mut self.config
    }

    pub fn isolation_tier(&self) -> IsolationTier {
        self.runner.isolation_tier()
    }

    /// True when a single-UID install may sign checks: only in builds with
    /// [`LOCAL_VERIFY_TEST_ENABLED`], only when `allow_single_uid_for_test` is set, and only
    /// on a test runner whose own tier is `process-jailed-degraded` (INV-TIER-2, INV-TIER-3).
    pub fn single_uid_test_override_active(&self) -> bool {
        LOCAL_VERIFY_TEST_ENABLED
            && self.config.allow_single_uid_for_test
            && self.runner.permits_single_uid_for_test()
            && self.runner.isolation_tier() == IsolationTier::ProcessJailedDegraded
    }

    /// Dispatch a `trustd.sock` request after verifying peer UID == `daemon_uid` (INV-AUTH-1).
    pub fn handle_trust_request(&mut self, peer_uid: u32, req: TrustRequest) -> TrustResponse {
        if peer_uid != self.config.daemon_uid {
            return TrustResponse::Error(TypedError::new(ErrorCode::Unauthorized, peer_uid as u64));
        }

        match req {
            TrustRequest::SubmitClaim(sub) => self.handle_submit_claim(*sub),
            TrustRequest::RetractClaim { claim_id } => self.handle_agent_retract(claim_id),
            TrustRequest::RequestCheck { claim_id, mode } => {
                self.handle_request_check(claim_id, mode)
            }
            TrustRequest::GetCheckpoint => {
                let cp = self.store.current_checkpoint();
                TrustResponse::Checkpoint {
                    claims_seq: cp.seq,
                    head_hash: cp.head_hash,
                    signature: cp.signature,
                }
            }
            TrustRequest::TransferClaims(req) => self.handle_transfer_claims(*req),
        }
    }

    /// Dispatch a `human.sock` request enforcing INV-AUTH-3 and INV-CLM-2.
    pub fn handle_human_request(&mut self, peer_uid: u32, req: HumanRequest) -> HumanResponse {
        match req {
            HumanRequest::EnrollHuman { public_key, key_id } => {
                self.handle_enroll_human(peer_uid, public_key, key_id)
            }
            HumanRequest::ConfirmProposal {
                proposal_id,
                signature,
            } => self.handle_confirm_proposal(peer_uid, proposal_id, signature),
            HumanRequest::RetractAny {
                claim_id,
                signature,
            } => self.handle_human_retract(peer_uid, claim_id, signature),
        }
    }

    fn handle_submit_claim(&mut self, req: SubmitClaimRequest) -> TrustResponse {
        if self.store.is_rollback_locked() {
            return TrustResponse::Error(TypedError::new(ErrorCode::RollbackDetected, 0));
        }

        // INV-CLM-1: Always re-validate claim value grammar and bounds inside Zone 1A.
        if req.value.validate().is_err() {
            return TrustResponse::Error(TypedError::new(ErrorCode::ValidationFailed, 1));
        }

        // S11 (§7.4): `const` claims must bind `fn_id.entry_va == value.va` so the
        // attestation's `entry_va` invariant always holds.
        if let ClaimValue::Const(ref const_val) = req.value
            && req.fn_id.entry_va != const_val.va
        {
            return TrustResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 4));
        }

        // Determine effective tier & contradiction state (§4.4, INV-AUTH-1):
        // - `trustd.sock` can never produce `Verified` or `Human`.
        // - `note` claims cannot exceed `Guess` without human confirmation.
        // - If a write-time mechanical check ran and failed, the claim stays at `Guess`
        //   and is marked `contradicted = true`.
        let (effective_tier, contradicted) = match req.mech_check {
            Some(mc) => {
                if !req.value.kind().supports_mech_check() {
                    return TrustResponse::Error(TypedError::new(ErrorCode::ValidationFailed, 2));
                }
                if mc.passed {
                    (ClaimTier::Evidenced, false)
                } else {
                    (ClaimTier::Guess, true)
                }
            }
            None => {
                let tier = req.tier.into_claim_tier();
                if req.value.kind() == ClaimKind::Note && tier != ClaimTier::Guess {
                    return TrustResponse::Error(TypedError::new(ErrorCode::ValidationFailed, 3));
                }
                (tier, false)
            }
        };

        let outcome = match self.store.submit_claim(NewClaimParams {
            fn_id: req.fn_id,
            slice_sha256: req.slice_sha256,
            base_rev: req.base_rev,
            idempotency_key: req.idempotency_key,
            value: &req.value,
            effective_tier,
            contradicted,
            mech_check: req.mech_check,
            propose_human: req.propose_human,
            origin_human: false,
            claimed_fn_hash: req.claimed_fn_hash,
        }) {
            Ok(o) => o,
            Err(e) => return TrustResponse::Error(e.to_typed_error()),
        };

        if !outcome.deduplicated
            && let Err(e) = self.publish_after_commit()
        {
            return TrustResponse::Error(e.to_typed_error());
        }

        TrustResponse::ClaimCommitted {
            claim_id: outcome.claim_id,
            rev: outcome.rev,
            claims_seq: outcome.claims_seq,
            effective_tier: outcome.effective_tier,
            deduplicated: outcome.deduplicated,
        }
    }

    fn handle_agent_retract(&mut self, claim_id: u64) -> TrustResponse {
        if self.store.is_rollback_locked() {
            return TrustResponse::Error(TypedError::new(ErrorCode::RollbackDetected, 0));
        }

        let claim = match self.store.get_claim(claim_id) {
            Ok(Some(c)) => c,
            Ok(None) => {
                return TrustResponse::Error(TypedError::new(ErrorCode::NotFound, claim_id));
            }
            Err(e) => return TrustResponse::Error(e.to_typed_error()),
        };

        // §4.4: Agents may retract only their own `Guess` and `Evidenced` claims.
        if claim.origin_human || !matches!(claim.tier, ClaimTier::Guess | ClaimTier::Evidenced) {
            return TrustResponse::Error(TypedError::new(ErrorCode::Unauthorized, claim_id));
        }

        let seq = match self.store.retract_claim(claim_id, false) {
            Ok(s) => s,
            Err(e) => return TrustResponse::Error(e.to_typed_error()),
        };

        if let Err(e) = self.publish_after_commit() {
            return TrustResponse::Error(e.to_typed_error());
        }

        TrustResponse::ClaimRetracted {
            claim_id,
            claims_seq: seq,
        }
    }

    fn handle_transfer_claims(&mut self, req: TransferClaimsRequest) -> TrustResponse {
        let evidence = crate::transfer::ClosureEvidence::from_config(&self.config);
        let outcome = match crate::transfer::execute_transfer(&mut self.store, &req, evidence) {
            Ok(outcome) => outcome,
            Err(err) => return TrustResponse::Error(err),
        };
        if outcome.mutated
            && let Err(e) = self.publish_after_commit()
        {
            return TrustResponse::Error(e.to_typed_error());
        }
        TrustResponse::TransferCompleted(outcome.response)
    }

    fn handle_request_check(&mut self, claim_id: u64, mode: CheckMode) -> TrustResponse {
        if self.store.is_rollback_locked() {
            return TrustResponse::Error(TypedError::new(ErrorCode::RollbackDetected, 0));
        }

        let claim = match self.store.get_claim(claim_id) {
            Ok(Some(c)) => c,
            Ok(None) => {
                return TrustResponse::Error(TypedError::new(ErrorCode::NotFound, claim_id));
            }
            Err(e) => return TrustResponse::Error(e.to_typed_error()),
        };

        if claim.retracted {
            return TrustResponse::Error(TypedError::new(ErrorCode::Conflict, claim_id));
        }

        if !claim.kind.supports_verification() {
            return TrustResponse::Error(TypedError::new(ErrorCode::Unsupported, claim_id));
        }
        if claim.kind == ClaimKind::Const && mode != CheckMode::Bytes {
            return TrustResponse::Error(TypedError::new(ErrorCode::Unsupported, claim_id));
        }

        // INV-TIER-3: Without UID separation between agent and `lyse-trust`, refuse to sign
        // any attestation and return verdict `Unsupported`, stopping claims at `Evidenced`.
        // The only exception is the test-only local runner, whose attestations are always
        // `process-jailed-degraded` (see `single_uid_test_override_active`).
        if !self.config.has_uid_separation() && !self.single_uid_test_override_active() {
            return TrustResponse::CheckCompleted {
                attestation_id: 0,
                claims_seq: self.store.head_seq(),
                verdict: Verdict::Unsupported,
                fail_feedback: None,
            };
        }

        // INV-TIER-2 (S8): Production `microvm-strict` requires `verify_uid` to be set
        // and distinct from `trust_uid`.
        if self.runner.requires_verify_uid_separation()
            && self.runner.isolation_tier() == IsolationTier::MicrovmStrict
            && !self.config.has_verify_uid_separation()
        {
            return TrustResponse::Error(TypedError::new(ErrorCode::TierUnavailable, 2));
        }

        // Rate-limit checks per workspace per hour (default 60, §7.5).
        let now_ms = current_time_ms();
        let window_start = now_ms.saturating_sub(self.config.rate_limit_window_ms);
        let recent = match self
            .store
            .count_recent_checks(&claim.slice_sha256, window_start)
        {
            Ok(n) => n,
            Err(e) => return TrustResponse::Error(e.to_typed_error()),
        };
        if recent >= self.config.max_checks_per_workspace_per_hour {
            return TrustResponse::Error(TypedError::new(ErrorCode::RateLimited, recent as u64));
        }

        // Step 1 (§5.6): Generate fresh 256-bit CSPRNG nonce and append `check_requested`.
        let nonce = match random_bytes::<32>() {
            Ok(n) => n,
            Err(_) => return TrustResponse::Error(TypedError::new(ErrorCode::Internal, 201)),
        };
        if let Err(e) =
            self.store
                .record_check_requested(nonce, claim.id, claim.slice_sha256, mode, now_ms)
        {
            return TrustResponse::Error(e.to_typed_error());
        }

        // Step 2 (§5.6, INV-1A-1, INV-2B-3): Copy sample as opaque byte stream into
        // `<state>/trust/samples/<binary_sha256>` and verify its SHA-256 matches the claim.
        let sample_copy_path = match self.prepare_and_verify_sample(&claim) {
            Ok(p) => p,
            Err(err) => return TrustResponse::Error(err),
        };

        // Step 3 (§5.6, INV-2B-3): Hash the verifier image from trustd's own directory.
        let verifier_image_hash = match sha256_file(&self.config.verifier_image_path) {
            Ok(h) => h,
            Err(_) => {
                return TrustResponse::Error(TypedError::new(ErrorCode::IntegrityFailure, 202));
            }
        };

        // Compute check_spec_hash, stub_spec_hash, input_domain_hash, seed & seed_commitment (§7.1).
        let check_spec_hash =
            compute_check_spec_hash(mode, &self.config.equiv_policy, &ObservableKind::ALL);
        let (stub_spec_hash, input_domain_hash) = match &claim.value {
            ClaimValue::Impl(imp) => (imp.stub_spec_hash(), imp.input_domain_hash()),
            _ => (Sha256::ZERO, Sha256::ZERO),
        };
        let seed = derive_check_seed(
            self.store.secrets().host_secret(),
            &nonce,
            &claim.claim_hash,
            &check_spec_hash,
            &input_domain_hash,
        );
        let seed_commitment = compute_seed_commitment(&seed);

        // S2 & INV-ID-3:
        // - If this is a first check and the claim recorded an explicit `claimed_fn_hash`,
        //   send it so Zone 2B enforces strict `INV-2B-7` equality.
        // - If no hash was recorded yet OR this is a re-check after a prior attestation
        //   (e.g. after boundary refinement invalidated the old `attested_fn_hash`), send
        //   the zero sentinel `[0u8; 32]` so Zone 2B recomputes the authoritative
        //   `fn_content_hash` from the immutable sample and `trustd` binds the fresh hash
        //   on `Pass`.
        let default_alg = match claim.kind {
            ClaimKind::Const => FnHashAlg::RangeV1,
            _ => FnHashAlg::LyseFnHashV1,
        };
        let expected_fn_hash = if claim.attested_fn_hash.is_some() {
            FnContentHash {
                alg: default_alg,
                hash: Sha256::ZERO,
            }
        } else if let Some(claimed) = claim.claimed_fn_hash
            && claimed.alg == default_alg
        {
            claimed
        } else {
            FnContentHash {
                alg: default_alg,
                hash: Sha256::ZERO,
            }
        };

        // Step 4 & 5 (§5.6, S1): Per-check socket under `<state>/trust-v2b/<nonce_hex>.sock`
        // (outside `<state>/trust/` `0700` so `lyse-verify` can connect via group ownership).
        let vsock_path = self
            .config
            .v2b_sock_dir
            .join(format!("{}.sock", hex_encode(&nonce)));

        let worker_req = WorkerRequest::VerifyCheck {
            nonce,
            seed,
            fn_id: claim.fn_id,
            expected_fn_hash,
            mode,
            claim_value: claim.value.clone(),
            min_block_coverage_bps: self.config.equiv_policy.min_block_coverage_bps,
            max_cases: self.config.equiv_policy.min_corpus_cases,
        };

        let check_input = Zone2BCheckInput {
            vsock_path,
            vsock_gid: self.config.verify_gid,
            kernel_path: self.config.kernel_path.clone(),
            verifier_image_path: self.config.verifier_image_path.clone(),
            sample_copy_path,
            binary_sha256: *claim.fn_id.binary_sha256.as_sha256(),
            rootfs_sha256: verifier_image_hash,
            request: worker_req,
            expected_nonce: nonce,
            timeout: self.config.check_timeout,
        };

        // Step 6: Run ephemeral Zone 2B check (runner kills VM on return, INV-2B-1).
        let worker_verdict = match self.runner.run_check(&check_input) {
            Ok(v) => v,
            Err(err) => return TrustResponse::Error(err),
        };

        // Step 7: Validate verdict, sign attestation, commit, publish snapshot.
        match self.finalize_verdict(
            &claim,
            mode,
            nonce,
            expected_fn_hash,
            verifier_image_hash,
            check_spec_hash,
            stub_spec_hash,
            input_domain_hash,
            seed_commitment,
            worker_verdict,
        ) {
            Ok(resp) => resp,
            Err(err) => TrustResponse::Error(err),
        }
    }

    /// Validate a Zone 2B [`TypedVerdict`] bound to `expected_nonce`, recompute pass
    /// conditions (INV-ATT-3), sign every verdict (INV-ATT-1), commit to `claims.db`,
    /// and publish snapshot.
    ///
    /// Exposed publicly so integration and forgery tests can directly verify nonce-replay
    /// (`E_NONCE_REUSED`) and channel-nonce-mismatch (`E_NONCE_INVALID`) handling.
    #[allow(clippy::too_many_arguments)]
    pub fn finalize_verdict(
        &mut self,
        claim: &StoredClaim,
        mode: CheckMode,
        expected_nonce: [u8; 32],
        expected_fn_hash: FnContentHash,
        verifier_image_hash: Sha256,
        check_spec_hash: Sha256,
        stub_spec_hash: Sha256,
        input_domain_hash: Sha256,
        seed_commitment: Sha256,
        worker_verdict: TypedVerdict,
    ) -> Result<TrustResponse, TypedError> {
        // INV-2B-2 & INV-ATT-2: Verdict nonce MUST match the exact per-check channel nonce.
        if worker_verdict.nonce != expected_nonce {
            return Err(TypedError::new(ErrorCode::NonceInvalid, 1));
        }

        // INV-ID-1 (S4): Zone 2B's `slice_sha256` is authoritative.
        // If Zone 2B disagrees with the claim's `slice_sha256`:
        // - If an existing `authoritative = 1` entry already exists and disagrees with Zone 2B,
        //   reject with `E_SLICE_MAPPING_CONFLICT`.
        // - If the existing entry is non-authoritative (`authoritative = 0`) or absent (or
        //   already authoritatively matches Zone 2B), allow `record_check_completed` to replace
        //   the poisoned non-authoritative mapping with Zone 2B's `slice_sha256` (`authoritative = 1`)
        //   and record a signed `Inconclusive(FnHashMismatch)` attestation!
        let slice_mismatched = worker_verdict.slice_sha256 != claim.slice_sha256;
        if slice_mismatched {
            let existing = self
                .store
                .get_slice_mapping(&claim.fn_id.binary_sha256, claim.fn_id.slice_id)
                .map_err(|e| e.to_typed_error())?;
            if let Some((existing_slice, true)) = existing
                && existing_slice != worker_verdict.slice_sha256
            {
                return Err(TypedError::new(ErrorCode::SliceMappingConflict, 1));
            }
        }

        // INV-ATT-3 & S18: Recompute pass conditions strictly from typed measurements.
        // S28: the algorithm must match even for the zero sentinel, so a `w-verify` that
        // answers a `const` claim (`RangeV1`) with `LyseFnHashV1` is never bound.
        let fn_hash_matched = worker_verdict.verdict
            != Verdict::Inconclusive(InconclusiveReason::FnHashMismatch)
            && worker_verdict.fn_content_hash.hash != Sha256::ZERO
            && worker_verdict.fn_content_hash.alg == expected_fn_hash.alg
            && (expected_fn_hash.hash == Sha256::ZERO
                || worker_verdict.fn_content_hash == expected_fn_hash);

        let final_verdict = if slice_mismatched {
            Verdict::Inconclusive(InconclusiveReason::FnHashMismatch)
        } else {
            match mode {
                CheckMode::Equiv => {
                    let metrics = EquivMetrics {
                        cases_run: worker_verdict.cases_run,
                        coverage: worker_verdict.coverage,
                        unsupported_insns: worker_verdict.unsupported_insns,
                        fp_simd_insns: worker_verdict.fp_simd_insns,
                        unstubbed_calls: worker_verdict.unstubbed_calls,
                        budget_exhausted: worker_verdict.budget_exhausted,
                        fn_hash_matched,
                        has_divergence: worker_verdict.verdict == Verdict::Fail
                            || worker_verdict.fail_feedback.is_some(),
                    };
                    validate_equiv_verdict(
                        worker_verdict.verdict,
                        &metrics,
                        &self.config.equiv_policy,
                    )
                }
                CheckMode::Bytes => {
                    if worker_verdict.verdict == Verdict::Unsupported {
                        Verdict::Unsupported
                    } else if worker_verdict.verdict == Verdict::Fail
                        || worker_verdict.fail_feedback.is_some()
                    {
                        Verdict::Fail
                    } else if !fn_hash_matched {
                        Verdict::Inconclusive(InconclusiveReason::FnHashMismatch)
                    } else if worker_verdict.unsupported_insns > 0 {
                        Verdict::Inconclusive(InconclusiveReason::UnsupportedInsn)
                    } else {
                        worker_verdict.verdict
                    }
                }
            }
        };

        // INV-ATT-5: Stingy fail feedback is validated and retained ONLY on `Verdict::Fail`.
        let fail_feedback = if final_verdict == Verdict::Fail {
            if let Some(fb) = worker_verdict.fail_feedback {
                fb.validate()
                    .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 10))?;
                Some(fb)
            } else {
                None
            }
        } else {
            None
        };

        // INV-TIER-2: Isolation tier comes from Zone 1A's own runner, never from `lysed`.
        let isolation_tier = self.runner.isolation_tier();

        // Build sorted, deduplicated assumptions list (§7.1, §7.3).
        let mut assumptions = worker_verdict.assumptions;
        if isolation_tier == IsolationTier::ProcessJailedDegraded {
            assumptions.push(AssumptionCode::ProcessJailedDegraded);
        }
        if let ClaimValue::Impl(ref imp) = claim.value {
            if !imp.stub_spec.is_empty() {
                assumptions.push(AssumptionCode::StubbedExternals);
            }
            if !imp.input_domain.is_empty() {
                assumptions.push(AssumptionCode::ConstrainedInputDomain);
            }
        }
        assumptions.sort();
        assumptions.dedup();

        // Build complete 20-field §7.1 AttestationPayload.
        let payload = AttestationPayload {
            schema_version: ATTESTATION_SCHEMA_VERSION,
            key_id: self.store.secrets().key_id(),
            nonce: expected_nonce,
            binary_sha256: claim.fn_id.binary_sha256,
            slice_id: claim.fn_id.slice_id,
            entry_va: claim.fn_id.entry_va,
            fn_content_hash: worker_verdict.fn_content_hash,
            claim_hash: claim.claim_hash,
            verifier_image_hash,
            sleigh_spec_hash: self.config.sleigh_spec_hash,
            check_spec_hash,
            stub_spec_hash,
            input_domain_hash,
            seed_commitment,
            target_arch_abi: worker_verdict.target_arch_abi,
            isolation_tier,
            evidence_zones: vec![EvidenceZone::Zone2B],
            coverage: worker_verdict.coverage,
            assumptions,
            verdict: final_verdict,
        };

        // INV-ATT-1: Sign and record EVERY verdict (`pass`, `fail`, `inconclusive`, `unsupported`).
        let (payload_bytes, signature) = self
            .store
            .secrets()
            .sign_attestation(&payload)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 205))?;

        let checked_items = (worker_verdict.cases_run > 0).then_some(worker_verdict.cases_run);
        let commit = self
            .store
            .record_check_completed(
                claim.id,
                mode,
                worker_verdict.slice_sha256,
                &payload,
                &payload_bytes,
                signature,
                fail_feedback.as_ref(),
                checked_items,
            )
            .map_err(|e| e.to_typed_error())?;

        self.publish_after_commit()
            .map_err(|e| e.to_typed_error())?;

        Ok(TrustResponse::CheckCompleted {
            attestation_id: commit.attestation_id,
            claims_seq: commit.claims_seq,
            verdict: final_verdict,
            fail_feedback,
        })
    }

    fn prepare_and_verify_sample(&self, claim: &StoredClaim) -> Result<PathBuf, TypedError> {
        let bin_hex = claim.fn_id.binary_sha256.as_sha256().to_hex();
        let trust_sample = self.store.trust_dir().join("samples").join(&bin_hex);

        if trust_sample.exists() {
            let computed = sha256_file(&trust_sample)
                .map_err(|_| TypedError::new(ErrorCode::SampleHashMismatch, 1))?;
            if computed != *claim.fn_id.binary_sha256.as_sha256() {
                return Err(TypedError::new(ErrorCode::SampleHashMismatch, 2));
            }
            return Ok(trust_sample);
        }

        let src_sample = self.config.samples_src_dir.join(&bin_hex);
        if !src_sample.exists() {
            return Err(TypedError::new(ErrorCode::NotFound, 203));
        }

        let (_len, computed) = copy_opaque_and_hash(
            &src_sample,
            &trust_sample,
            0o444,
            self.config.max_sample_bytes,
        )
        .map_err(|_| TypedError::new(ErrorCode::SampleHashMismatch, 3))?;

        if computed != *claim.fn_id.binary_sha256.as_sha256() {
            let _ = std::fs::remove_file(&trust_sample);
            return Err(TypedError::new(ErrorCode::SampleHashMismatch, 4));
        }
        Ok(trust_sample)
    }

    fn handle_enroll_human(
        &mut self,
        peer_uid: u32,
        public_key: [u8; 32],
        key_id: [u8; 16],
    ) -> HumanResponse {
        if self.store.is_rollback_locked() {
            return HumanResponse::Error(TypedError::new(ErrorCode::RollbackDetected, 0));
        }

        // Only root, `lyse-trust`, or a dedicated operator UID (distinct from agent UID)
        // may enroll human keys over `human.sock` (INV-AUTH-3).
        let authorized = peer_uid == 0
            || peer_uid == self.config.trust_uid
            || (peer_uid == self.config.operator_uid && self.config.has_dedicated_operator_uid());
        if !authorized {
            return HumanResponse::Error(TypedError::new(ErrorCode::Unauthorized, peer_uid as u64));
        }

        let vk = match VerifyingKey::from_bytes(&public_key) {
            Ok(v) => v,
            Err(_) => {
                return HumanResponse::Error(TypedError::new(ErrorCode::ValidationFailed, 1));
            }
        };
        let expected_kid = compute_key_id(&vk);
        if key_id != expected_kid {
            return HumanResponse::Error(TypedError::new(ErrorCode::ValidationFailed, 2));
        }

        if let Err(e) = self.store.enroll_human_key(key_id, public_key, "human") {
            return HumanResponse::Error(e.to_typed_error());
        }
        if let Err(e) = self.publish_after_commit() {
            return HumanResponse::Error(e.to_typed_error());
        }

        HumanResponse::HumanEnrolled { key_id }
    }

    fn handle_confirm_proposal(
        &mut self,
        peer_uid: u32,
        proposal_id: u64,
        signature: Option<[u8; 64]>,
    ) -> HumanResponse {
        if self.store.is_rollback_locked() {
            return HumanResponse::Error(TypedError::new(ErrorCode::RollbackDetected, 0));
        }

        let proposal = match self.store.get_proposal(proposal_id) {
            Ok(Some(p)) => p,
            Ok(None) => {
                return HumanResponse::Error(TypedError::new(ErrorCode::NotFound, proposal_id));
            }
            Err(e) => return HumanResponse::Error(e.to_typed_error()),
        };

        if proposal.confirmed {
            return HumanResponse::Error(TypedError::new(ErrorCode::Conflict, proposal_id));
        }

        // INV-AUTH-3:
        // Path 1: Valid signature from an enrolled human-held Ed25519 key (REQUIRED when
        //         operator runs under the same OS account as the agent).
        // Path 2: Dedicated operator UID (`peer_uid == operator_uid && operator_uid != agent_uid`).
        let confirmed_by_key_id = match signature {
            Some(sig) => {
                let keys = match self.store.list_human_keys() {
                    Ok(k) => k,
                    Err(e) => return HumanResponse::Error(e.to_typed_error()),
                };
                let matched = keys.into_iter().find(|(_, vk)| {
                    verify_human_confirm(vk, proposal_id, &proposal.claim.claim_hash, &sig)
                });
                match matched {
                    Some((kid, _)) => Some(kid),
                    None => {
                        return HumanResponse::Error(TypedError::new(
                            ErrorCode::Unauthorized,
                            proposal_id,
                        ));
                    }
                }
            }
            None => {
                if peer_uid == self.config.operator_uid && self.config.has_dedicated_operator_uid()
                {
                    None
                } else {
                    return HumanResponse::Error(TypedError::new(
                        ErrorCode::Unauthorized,
                        peer_uid as u64,
                    ));
                }
            }
        };

        let outcome = match self
            .store
            .confirm_proposal(proposal_id, confirmed_by_key_id)
        {
            Ok(o) => o,
            Err(e) => return HumanResponse::Error(e.to_typed_error()),
        };

        if let Err(e) = self.publish_after_commit() {
            return HumanResponse::Error(e.to_typed_error());
        }

        HumanResponse::ProposalConfirmed {
            claim_id: outcome.claim_id,
            rev: outcome.rev,
            claims_seq: outcome.claims_seq,
        }
    }

    fn handle_human_retract(
        &mut self,
        peer_uid: u32,
        claim_id: u64,
        signature: Option<[u8; 64]>,
    ) -> HumanResponse {
        if self.store.is_rollback_locked() {
            return HumanResponse::Error(TypedError::new(ErrorCode::RollbackDetected, 0));
        }

        let claim = match self.store.get_claim(claim_id) {
            Ok(Some(c)) => c,
            Ok(None) => {
                return HumanResponse::Error(TypedError::new(ErrorCode::NotFound, claim_id));
            }
            Err(e) => return HumanResponse::Error(e.to_typed_error()),
        };

        // Enforce INV-AUTH-3 on human retractions as well.
        match signature {
            Some(sig) => {
                let keys = match self.store.list_human_keys() {
                    Ok(k) => k,
                    Err(e) => return HumanResponse::Error(e.to_typed_error()),
                };
                let ok = keys
                    .iter()
                    .any(|(_, vk)| verify_human_retract(vk, claim_id, &claim.claim_hash, &sig));
                if !ok {
                    return HumanResponse::Error(TypedError::new(
                        ErrorCode::Unauthorized,
                        claim_id,
                    ));
                }
            }
            None => {
                if !(peer_uid == self.config.operator_uid
                    && self.config.has_dedicated_operator_uid())
                {
                    return HumanResponse::Error(TypedError::new(
                        ErrorCode::Unauthorized,
                        peer_uid as u64,
                    ));
                }
            }
        }

        // INV-CLM-2: Retracting a claim marks only the claim row retracted;
        // attestation and check rows remain immutable and untouched.
        let seq = match self.store.retract_claim(claim_id, true) {
            Ok(s) => s,
            Err(e) => return HumanResponse::Error(e.to_typed_error()),
        };

        if let Err(e) = self.publish_after_commit() {
            return HumanResponse::Error(e.to_typed_error());
        }

        HumanResponse::ClaimRetracted {
            claim_id,
            claims_seq: seq,
        }
    }

    fn publish_after_commit(&mut self) -> Result<(), StoreError> {
        if self.config.publish_immediately_on_commit {
            self.store.publish_snapshot_now()
        } else {
            let _ = self.store.publish_snapshot_rate_limited()?;
            Ok(())
        }
    }
}

fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis() as u64
}
