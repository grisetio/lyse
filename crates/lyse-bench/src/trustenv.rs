//! In-process `lyse-trust` environments shared by the leak and forgery suites:
//! a scripted Zone 2B runner, claim-submission helpers, and read-only inspection
//! helpers for `lyse-trust`'s published `claims.db`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lyse_proto::attest::{
    AssumptionCode, BlockCoverage, CheckMode, DataModel, FailFeedback, IsolationTier,
    TargetArchAbi, TargetTriple, Verdict,
};
use lyse_proto::claim::{ClaimValue, SubmittableClaimTier, claim_idempotency_key};
use lyse_proto::id::{BinarySha256, FnContentHash, FnHashAlg, FnId, Sha256, SliceId, SliceSha256};
use lyse_proto::wire::{
    MechCheckResult, SubmitClaimRequest, TrustRequest, TrustResponse, TypedError, TypedVerdict,
};
use lyse_trust::crypto::HostSecrets;
use lyse_trust::engine::{TrustConfig, TrustEngine};
use lyse_trust::spawner::{Zone2BCheckInput, Zone2BRunner};
use lyse_trust::store::TrustStore;
use rusqlite::{Connection, OpenFlags};

use crate::util::{Result, err};

/// What the scripted Zone 2B runner answers next.
#[derive(Debug, Clone)]
pub enum Script {
    Pass,
    /// Pass with this many of 100 blocks hit.
    LowCoverage(u32),
    FpSimd,
    UnsupportedInsn,
    WrongNonce,
    BadSlice,
    Fail(FailFeedback),
    /// A worker-side typed error.
    Error(TypedError),
}

/// Scripted Zone 2B runner. Records the seed of every request it sees.
pub struct ScriptedRunner {
    pub tier: IsolationTier,
    pub slice: SliceSha256,
    pub script: Mutex<Script>,
    pub seeds: Mutex<Vec<[u8; 32]>>,
}

impl ScriptedRunner {
    pub fn new(tier: IsolationTier, slice: SliceSha256) -> Arc<Self> {
        Arc::new(Self {
            tier,
            slice,
            script: Mutex::new(Script::Pass),
            seeds: Mutex::new(Vec::new()),
        })
    }

    pub fn set(&self, s: Script) {
        *self.script.lock().unwrap_or_else(|e| e.into_inner()) = s;
    }

    pub fn seeds(&self) -> Vec<[u8; 32]> {
        self.seeds.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// A verdict that satisfies the default equivalence policy.
pub fn passing_verdict(nonce: [u8; 32], slice: SliceSha256) -> TypedVerdict {
    TypedVerdict {
        nonce,
        slice_sha256: slice,
        fn_content_hash: FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::digest(b"lyse-bench recomputed fn hash"),
        },
        target_arch_abi: TargetArchAbi {
            triple: TargetTriple::Arm64AppleDarwin,
            data_model: DataModel::Lp64,
        },
        coverage: BlockCoverage {
            hit_blocks: 19,
            total_blocks: 20,
        },
        cases_run: 1024,
        unsupported_insns: 0,
        fp_simd_insns: 0,
        unstubbed_calls: 0,
        budget_exhausted: false,
        assumptions: vec![
            AssumptionCode::BoundedCorpus,
            AssumptionCode::NoFloatingPoint,
            AssumptionCode::NoSimd,
        ],
        verdict: Verdict::Pass,
        fail_feedback: None,
    }
}

impl Zone2BRunner for ScriptedRunner {
    fn isolation_tier(&self) -> IsolationTier {
        self.tier
    }

    fn run_check(&self, input: &Zone2BCheckInput) -> std::result::Result<TypedVerdict, TypedError> {
        if let lyse_proto::wire::WorkerRequest::VerifyCheck { seed, .. } = &input.request {
            self.seeds
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(*seed);
        }
        let mut v = passing_verdict(input.expected_nonce, self.slice);
        match self
            .script
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            Script::Pass => {}
            Script::LowCoverage(hit) => {
                v.coverage = BlockCoverage {
                    hit_blocks: hit,
                    total_blocks: 100,
                };
            }
            Script::FpSimd => v.fp_simd_insns = 3,
            Script::UnsupportedInsn => v.unsupported_insns = 1,
            Script::WrongNonce => v.nonce[0] ^= 0xff,
            Script::BadSlice => v.slice_sha256 = SliceSha256::digest(b"lyse-bench other slice"),
            Script::Fail(fb) => {
                v.verdict = Verdict::Fail;
                v.fail_feedback = Some(fb);
            }
            Script::Error(e) => return Err(e),
        }
        Ok(v)
    }
}

/// UIDs of one trust environment.
#[derive(Debug, Clone, Copy)]
pub struct Uids {
    pub trust: u32,
    pub daemon: u32,
    pub operator: u32,
    pub agent: u32,
}

impl Uids {
    /// Fully separated UIDs, none of them the caller's.
    pub fn separated(base: u32) -> Self {
        Self {
            trust: base.wrapping_add(10),
            daemon: base.wrapping_add(20),
            operator: base.wrapping_add(30),
            agent: base.wrapping_add(40),
        }
    }
}

/// One isolated trust state directory with a provisioned sample.
pub struct TrustEnv {
    pub root: PathBuf,
    pub secrets: HostSecrets,
    pub cfg: TrustConfig,
    pub sample: Vec<u8>,
    pub fn_id: FnId,
    pub slice: SliceSha256,
}

impl TrustEnv {
    /// Generate keys, `trust.pub`, the sample store, and a fake kernel and
    /// verifier image under `root`.
    pub fn create(root: &Path, sample: &[u8], entry_va: u64, uids: Uids) -> Result<Self> {
        fs::create_dir_all(root)?;
        let secrets = HostSecrets::generate()?;
        let trust_dir = root.join("trust");
        secrets
            .save(&trust_dir, &root.join("trust.pub"), true)
            .map_err(|e| err(format!("trust secrets: {e}")))?;
        let samples = root.join("samples");
        fs::create_dir_all(&samples)?;
        let bin = BinarySha256::digest(sample);
        fs::write(samples.join(bin.as_sha256().to_hex()), sample)?;
        fs::write(trust_dir.join("vmlinux"), b"lyse-bench fake kernel")?;
        fs::write(
            trust_dir.join("verifier.img"),
            b"lyse-bench fake verifier image",
        )?;
        let mut cfg = TrustConfig::with_uids(
            root.to_path_buf(),
            uids.trust,
            uids.daemon,
            uids.operator,
            uids.agent,
        );
        cfg.trust_pub_path = root.join("trust.pub");
        cfg.publish_min_interval = Duration::ZERO;
        Ok(Self {
            root: root.to_path_buf(),
            secrets,
            cfg,
            sample: sample.to_vec(),
            fn_id: FnId {
                binary_sha256: bin,
                slice_id: SliceId::Thin,
                entry_va,
            },
            slice: SliceSha256::digest(sample),
        })
    }

    pub fn open_store(&self) -> Result<TrustStore> {
        TrustStore::open(&self.root, self.secrets.clone(), Duration::ZERO)
            .map_err(|e| err(format!("trust store: {e}")))
    }

    pub fn engine(&self, runner: Arc<ScriptedRunner>) -> Result<TrustEngine> {
        Ok(TrustEngine::new(
            self.open_store()?,
            self.cfg.clone(),
            runner as Arc<dyn Zone2BRunner>,
        ))
    }

    pub fn fn_at(&self, entry_va: u64) -> FnId {
        FnId {
            entry_va,
            ..self.fn_id
        }
    }

    pub fn published_db(&self) -> PathBuf {
        self.root.join("trust-pub").join("claims.db")
    }
}

/// A `SubmitClaim` request at `base_rev`.
pub fn submit(
    fn_id: FnId,
    slice: SliceSha256,
    value: ClaimValue,
    tier: SubmittableClaimTier,
    base_rev: u64,
    mech: bool,
    propose_human: bool,
) -> TrustRequest {
    let mech_check = mech.then_some(MechCheckResult {
        passed: true,
        reason_code: 0,
        checked_items: 4,
    });
    TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
        fn_id,
        slice_sha256: slice,
        base_rev,
        idempotency_key: claim_idempotency_key(&fn_id, &slice, &value, base_rev),
        value,
        claimed_fn_hash: None,
        tier,
        mech_check,
        propose_human,
    }))
}

/// `claim_id` of a committed claim, or the response as an error.
pub fn committed(r: &TrustResponse) -> std::result::Result<u64, String> {
    match r {
        TrustResponse::ClaimCommitted { claim_id, .. } => Ok(*claim_id),
        other => Err(format!("{other:?}")),
    }
}

/// Read-only immutable connection to a published snapshot.
pub fn open_ro(path: &Path) -> Result<Connection> {
    Ok(Connection::open_with_flags(
        format!("file:{}?mode=ro&immutable=1", path.display()),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?)
}

/// Count of claims at the Verified and Human tiers in a published `claims.db`.
pub fn elevated_counts(published: &Path) -> Result<(i64, i64)> {
    if !published.exists() {
        return Ok((0, 0));
    }
    let c = open_ro(published)?;
    let v = c.query_row(
        "SELECT COUNT(*) FROM claim WHERE tier = 'verified'",
        [],
        |r| r.get(0),
    )?;
    let h = c.query_row("SELECT COUNT(*) FROM claim WHERE tier = 'human'", [], |r| {
        r.get(0)
    })?;
    Ok((v, h))
}

/// Summary of one claim row in `lyse-trust`'s published `claims.db`.
#[derive(Debug, Clone)]
pub struct ClaimSummary {
    pub id: i64,
    pub entry_va: u64,
    pub kind: String,
}

/// Read claim summaries and signed attestation IDs directly from `lyse-trust`'s
/// published `claims.db` (no republishing or schema translation).
pub fn read_published_summary(trust_published: &Path) -> Result<(Vec<ClaimSummary>, Vec<String>)> {
    let c = open_ro(trust_published)?;
    let mut claims = Vec::new();
    {
        let mut st = c.prepare("SELECT id, entry_va, kind FROM claim ORDER BY id")?;
        let rows = st.query_map([], |r| {
            Ok(ClaimSummary {
                id: r.get(0)?,
                entry_va: r.get::<_, i64>(1)? as u64,
                kind: r.get(2)?,
            })
        })?;
        for row in rows {
            claims.push(row?);
        }
    }
    let mut att_ids = Vec::new();
    {
        let mut st = c.prepare(
            "SELECT att_id FROM \"check\" WHERE att_id IS NOT NULL AND payload IS NOT NULL ORDER BY id",
        )?;
        let rows = st.query_map([], |r| r.get::<_, i64>(0).map(|id| id.to_string()))?;
        for row in rows {
            att_ids.push(row?);
        }
    }
    Ok((claims, att_ids))
}

/// Run `RequestCheck` and return the response.
pub fn request_check(
    engine: &mut TrustEngine,
    uid: u32,
    claim_id: u64,
    mode: CheckMode,
) -> TrustResponse {
    engine.handle_trust_request(uid, TrustRequest::RequestCheck { claim_id, mode })
}
