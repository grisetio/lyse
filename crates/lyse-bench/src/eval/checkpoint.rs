//! Crash-resilient per-attempt checkpoints of `lyse-bench eval --out <DIR>` (`--resume`).
//!
//! A run that writes a bundle keeps two files in `<out>` until its bundle is complete:
//!
//! - `checkpoint.meta.json`: schema `lyse-bench-checkpoint-v1`. It holds the run
//!   fingerprint (git commit and dirty flag, suite, split, slice, task list, RNG seed,
//!   protocol, driver and its version, model, effort, budget, arms, seeds, jobs), the
//!   `run_id`, and the calibration results (`calibrations`, `catalog_by_arm`,
//!   `initial_meta`, `calibration_notes`, `holdout`). It is written once, after
//!   calibration, by write-temp-then-rename.
//! - `attempts.checkpoint.jsonl`: one line per finished attempt, appended and
//!   `sync_data`'d as each attempt ends:
//!   `{"schedule_idx":N,"run_id":...,"task_id":...,"arm":...,"seed":S,"record":{...},"meta":{...}}`.
//!   `record` is a lossless copy of the [`AttemptRecord`] (floats as exact decimal
//!   strings, `export_answer` kept), so a resumed bundle is byte-identical to an
//!   uninterrupted one.
//!
//! `--resume` verifies every fingerprint field against the current invocation, then
//! reuses the run id and calibrations and runs only the attempts that have no line.
//! `driver_crash` attempts are never written, and any found on load are ignored, so they
//! run again.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use lyse_proto::id::Sha256;

use super::AttemptMeta;
use super::driver::{CalibrationRecord, Driver, Outcome, claude_effort};
use super::json::{JsonValue, parse_json};
use super::oracle::{SecurityObs, TransferObs, VerifyObs};
use super::report::AttemptRecord;
use super::suite::{Axis, SliceSpec, Split, SplitAudit, Suite};
use super::usage::Usage;
use super::{Opts, driver_overrides};
use crate::util::{Result, err};

pub(super) const SCHEMA: &str = "lyse-bench-checkpoint-v1";
const RECEIPT_SCHEMA: &str = "lyse-bench-receipt-v1";
pub(super) const META_FILE: &str = "checkpoint.meta.json";
pub(super) const ATTEMPTS_FILE: &str = "attempts.checkpoint.jsonl";

pub(super) fn meta_path(out: &Path) -> PathBuf {
    out.join(META_FILE)
}

pub(super) fn attempts_path(out: &Path) -> PathBuf {
    out.join(ATTEMPTS_FILE)
}

/// True when `out` holds a finished bundle: `scorecard.md` and `receipt.json` exist and
/// no checkpoint is left. A bundle whose checkpoint is still present was interrupted
/// while being finalized and is completed again from its checkpoint.
pub(super) fn bundle_completed(out: &Path) -> bool {
    out.join("scorecard.md").is_file()
        && out.join("receipt.json").is_file()
        && !meta_path(out).exists()
}

/// Every field a resumed run must share with the run that wrote the checkpoint, in
/// `checkpoint.meta.json` order.
pub(super) struct Fingerprint(Vec<(&'static str, JsonValue)>);

/// The [`Fingerprint`] of this invocation. `suite.tasks` is the final task list (after
/// `--task`, `--slice-count` and `--skip-missing-external`).
#[allow(clippy::too_many_arguments)]
pub(super) fn run_fingerprint(
    o: &Opts,
    suite: &Suite,
    split_audit: &SplitAudit,
    slice: Option<&SliceSpec>,
    driver: Driver,
    driver_version: &str,
    model_label: &str,
    schedule_len: usize,
) -> Fingerprint {
    let mut ids = String::new();
    for t in &suite.tasks {
        ids.push_str(&t.id);
        ids.push('\n');
    }
    let strs = |v: Vec<String>| JsonValue::Array(v.into_iter().map(JsonValue::Str).collect());
    Fingerprint(vec![
        (
            "git_commit",
            JsonValue::from(split_audit.git_commit.as_str()),
        ),
        ("git_dirty", JsonValue::from(split_audit.git_dirty)),
        ("suite_id", JsonValue::from(suite.suite_id.as_str())),
        ("suite_sha256", JsonValue::from(suite.raw_sha256.as_str())),
        ("split", JsonValue::from(suite.split.as_str())),
        (
            "holdout_lock_sha256",
            JsonValue::opt_str(split_audit.holdout_lock_sha256.as_deref()),
        ),
        (
            "private_commitment_sha256",
            JsonValue::opt_str(split_audit.private_commitment_sha256.as_deref()),
        ),
        (
            "task_ids_sha256",
            JsonValue::from(Sha256::digest(ids.as_bytes()).to_hex()),
        ),
        (
            "slice_count",
            JsonValue::opt_u64(slice.map(|s| s.count as u64)),
        ),
        ("slice_seed", JsonValue::opt_u64(slice.map(|s| s.seed))),
        (
            "slice_ids_sha256",
            JsonValue::opt_str(slice.map(|s| s.ids_sha256.as_str())),
        ),
        ("rng_seed", JsonValue::from(o.rng_seed)),
        ("protocol", JsonValue::from(o.protocol.as_str())),
        ("driver", JsonValue::from(driver.as_str())),
        ("driver_version", JsonValue::from(driver_version)),
        (
            "driver_overrides",
            JsonValue::obj(
                driver_overrides(driver)
                    .into_iter()
                    .map(|(k, v)| (k, JsonValue::Str(v))),
            ),
        ),
        ("model", JsonValue::from(model_label)),
        (
            "claude_effort",
            JsonValue::opt_str(
                (driver == Driver::Claude)
                    .then(claude_effort)
                    .flatten()
                    .as_deref(),
            ),
        ),
        (
            "budget",
            JsonValue::obj([
                ("max_turns", JsonValue::from(o.max_turns)),
                ("max_tokens", JsonValue::from(o.max_tokens)),
                ("wall_ms", JsonValue::from(o.wall_ms)),
                ("setup_ms_max", JsonValue::from(o.setup_ms_max)),
            ]),
        ),
        (
            "arms",
            strs(o.arms.iter().map(|a| a.arm.as_str().to_string()).collect()),
        ),
        (
            "arm_scripts",
            strs(o.arms.iter().map(|a| a.script.clone()).collect()),
        ),
        ("seeds", JsonValue::from(o.seeds)),
        ("jobs", JsonValue::from(o.jobs)),
        ("schedule_len", JsonValue::from(schedule_len)),
        ("eager", JsonValue::from(o.eager)),
        ("trust_mode", JsonValue::from(o.trust_mode.as_str())),
        ("pin_cpu", JsonValue::opt_u64(o.pin_cpu.map(u64::from))),
        ("no_calibrate", JsonValue::from(o.no_calibrate)),
    ])
}

/// What a resumed run takes from `checkpoint.meta.json` instead of recomputing it.
#[derive(Debug, Clone, Default)]
pub(super) struct CheckpointMeta {
    pub(super) run_id: String,
    pub(super) calibrations: Vec<CalibrationRecord>,
    pub(super) catalog_by_arm: BTreeMap<String, u64>,
    /// Run metadata after calibration, before the first attempt.
    pub(super) binary_sha256s: BTreeMap<String, String>,
    pub(super) prompt_template_sha256s: BTreeMap<String, String>,
    /// Notes calibration added to the run notes.
    pub(super) calibration_notes: Vec<String>,
    /// [`SplitAudit::holdout_runs_to_date`] of the first invocation; a later one would
    /// count this run's own `pending` row of `holdout-runs.log` again.
    pub(super) holdout_runs_to_date: usize,
    pub(super) last_holdout_prompt_hash: Option<String>,
}

/// Write `checkpoint.meta.json` into `out` (created if missing) by write-temp, sync,
/// rename.
pub(super) fn write_meta(out: &Path, fp: &Fingerprint, m: &CheckpointMeta) -> Result<()> {
    fs::create_dir_all(out)?;
    let mut entries: Vec<(String, JsonValue)> = vec![
        ("schema".into(), JsonValue::from(SCHEMA)),
        ("run_id".into(), JsonValue::from(m.run_id.as_str())),
    ];
    entries.extend(fp.0.iter().map(|(k, v)| ((*k).to_string(), v.clone())));
    entries.extend([
        (
            "calibrations".into(),
            JsonValue::Array(
                m.calibrations
                    .iter()
                    .map(CalibrationRecord::to_json)
                    .collect(),
            ),
        ),
        (
            "catalog_by_arm".into(),
            JsonValue::obj(
                m.catalog_by_arm
                    .iter()
                    .map(|(k, &v)| (k.clone(), JsonValue::from(v))),
            ),
        ),
        (
            "initial_meta".into(),
            JsonValue::obj([
                ("binary_sha256s", str_map_json(&m.binary_sha256s)),
                (
                    "prompt_template_sha256s",
                    str_map_json(&m.prompt_template_sha256s),
                ),
            ]),
        ),
        (
            "calibration_notes".into(),
            JsonValue::Array(
                m.calibration_notes
                    .iter()
                    .map(|n| JsonValue::from(n.as_str()))
                    .collect(),
            ),
        ),
        (
            "holdout".into(),
            JsonValue::obj([
                ("runs_to_date", JsonValue::from(m.holdout_runs_to_date)),
                (
                    "last_prompt_hash",
                    JsonValue::opt_str(m.last_holdout_prompt_hash.as_deref()),
                ),
            ]),
        ),
    ]);
    let text = JsonValue::obj(entries).to_pretty_string();
    let path = meta_path(out);
    let tmp = out.join(format!("{META_FILE}.tmp"));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &path)?;
    sync_dir(out);
    Ok(())
}

/// Read `checkpoint.meta.json` of `out` and check it against `fp`. Every differing field
/// is named; a checkpoint of another run is never mixed into this one.
pub(super) fn load_meta(out: &Path, fp: &Fingerprint) -> Result<CheckpointMeta> {
    let path = meta_path(out);
    let text = fs::read_to_string(&path)
        .map_err(|e| err(format!("cannot read {}: {e}", path.display())))?;
    let v = parse_json(&text).map_err(|e| err(format!("{} is not JSON: {e}", path.display())))?;
    let schema = v.get("schema").and_then(JsonValue::as_str).unwrap_or("");
    if schema != SCHEMA {
        return Err(err(format!(
            "{} has schema {schema:?}, expected {SCHEMA:?}",
            path.display()
        )));
    }
    let mismatches: Vec<String> =
        fp.0.iter()
            .filter_map(|(k, now)| {
                let then = v.get(k).cloned().unwrap_or(JsonValue::Null);
                let (then, now) = (then.to_compact_string(), now.to_compact_string());
                (then != now).then(|| format!("{k}: checkpoint has {then}, this run has {now}"))
            })
            .collect();
    if !mismatches.is_empty() {
        return Err(err(format!(
            "--resume refused: {} was written by a different run ({}). Rerun with the original options and tree, or remove {} to start over",
            path.display(),
            mismatches.join("; "),
            out.display()
        )));
    }
    let o = Obj::new(&v, "checkpoint.meta.json")?;
    let initial = o.obj("initial_meta")?;
    let holdout = o.obj("holdout")?;
    let calibrations = o
        .arr("calibrations")?
        .iter()
        .map(decode_calibration)
        .collect::<Result<Vec<_>>>()?;
    let notes = o
        .arr("calibration_notes")?
        .iter()
        .map(|n| {
            n.as_str()
                .map(str::to_string)
                .ok_or_else(|| err("checkpoint.meta.json: calibration_notes holds a non-string"))
        })
        .collect::<Result<Vec<_>>>()?;
    let run_id = o.str("run_id")?;
    if run_id.is_empty() {
        return Err(err(format!("{} has an empty run_id", path.display())));
    }
    Ok(CheckpointMeta {
        run_id,
        calibrations,
        catalog_by_arm: o.u64_map("catalog_by_arm")?,
        binary_sha256s: initial.str_map("binary_sha256s")?,
        prompt_template_sha256s: initial.str_map("prompt_template_sha256s")?,
        calibration_notes: notes,
        holdout_runs_to_date: holdout.u64("runs_to_date")? as usize,
        last_holdout_prompt_hash: holdout.opt_str("last_prompt_hash")?,
    })
}

/// Fingerprint fields that `receipt.json` records under the same key and encoding.
/// `pin_cpu` is left out: the receipt keeps the pin a live stack reported, not the flag.
const RECEIPT_FINGERPRINT_FIELDS: [&str; 22] = [
    "git_commit",
    "git_dirty",
    "suite_id",
    "suite_sha256",
    "split",
    "holdout_lock_sha256",
    "private_commitment_sha256",
    "slice_count",
    "slice_seed",
    "slice_ids_sha256",
    "rng_seed",
    "protocol",
    "driver",
    "driver_version",
    "driver_overrides",
    "model",
    "claude_effort",
    "budget",
    "seeds",
    "jobs",
    "eager",
    "trust_mode",
];

/// Check that the finished bundle in `out` was written by this invocation, so `--resume`
/// of a completed bundle never reports success for a different run. `receipt.json` must
/// have schema `lyse-bench-receipt-v1` and match `fp` on every field it records (see
/// [`RECEIPT_FINGERPRINT_FIELDS`]); `attempts.jsonl` must hash to the receipt's
/// `attempts_jsonl_sha256` and hold exactly the `(task_id, arm, seed)` schedule
/// `expected`, in order, which covers the arms, the task list and the schedule length.
/// Task ids in errors are printed as `split` prints them.
pub(super) fn verify_completed_bundle(
    out: &Path,
    fp: &Fingerprint,
    split: Split,
    expected: &[(&str, &str, u32)],
) -> Result<()> {
    let refused = |why: String| {
        err(format!(
            "--resume refused: {} holds a finished bundle of a different run ({why}). Rerun with the original options and tree, or choose another --out",
            out.display()
        ))
    };
    let path = out.join("receipt.json");
    let text = fs::read_to_string(&path)
        .map_err(|e| refused(format!("cannot read {}: {e}", path.display())))?;
    let v =
        parse_json(&text).map_err(|e| refused(format!("{} is not JSON: {e}", path.display())))?;
    let schema = v.get("schema").and_then(JsonValue::as_str).unwrap_or("");
    if schema != RECEIPT_SCHEMA {
        return Err(refused(format!(
            "{} has schema {schema:?}, expected {RECEIPT_SCHEMA:?}",
            path.display()
        )));
    }
    let mismatches: Vec<String> =
        fp.0.iter()
            .filter(|(k, _)| RECEIPT_FINGERPRINT_FIELDS.contains(k))
            .filter_map(|(k, now)| {
                let then = v.get(k).cloned().unwrap_or(JsonValue::Null);
                let (then, now) = (then.to_compact_string(), now.to_compact_string());
                (then != now).then(|| format!("{k}: receipt has {then}, this run has {now}"))
            })
            .collect();
    if !mismatches.is_empty() {
        return Err(refused(mismatches.join("; ")));
    }

    let jsonl_path = out.join("attempts.jsonl");
    let jsonl = fs::read(&jsonl_path)
        .map_err(|e| refused(format!("cannot read {}: {e}", jsonl_path.display())))?;
    let recorded = v
        .get("attempts_jsonl_sha256")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    if Sha256::digest(&jsonl).to_hex() != recorded {
        return Err(refused(format!(
            "{} does not hash to the receipt's attempts_jsonl_sha256",
            jsonl_path.display()
        )));
    }
    let text = std::str::from_utf8(&jsonl)
        .map_err(|e| refused(format!("{} is not UTF-8: {e}", jsonl_path.display())))?;
    let rows: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if rows.len() != expected.len() {
        return Err(refused(format!(
            "attempts.jsonl has {} attempts, this run schedules {}",
            rows.len(),
            expected.len()
        )));
    }
    for (n, (row, &(task, arm, seed))) in rows.iter().zip(expected).enumerate() {
        let r = parse_json(row)
            .map_err(|e| refused(format!("attempts.jsonl line {} is not JSON: {e}", n + 1)))?;
        let got_task = r.get("task_id").and_then(JsonValue::as_str).unwrap_or("");
        let got_arm = r.get("arm").and_then(JsonValue::as_str).unwrap_or("");
        let got_seed = r.get("seed").and_then(JsonValue::as_u64);
        if (got_task, got_arm, got_seed) != (task, arm, Some(u64::from(seed))) {
            return Err(refused(format!(
                "attempts.jsonl line {} holds ({}, {got_arm}, seed {}) but this run schedules ({}, {arm}, seed {seed})",
                n + 1,
                super::display_task_id(split, got_task),
                got_seed.map_or_else(|| "?".to_string(), |s| s.to_string()),
                super::display_task_id(split, task),
            )));
        }
    }
    Ok(())
}

/// Attempts restored from `attempts.checkpoint.jsonl`, by schedule index.
pub(super) struct LoadedAttempts {
    pub(super) done: BTreeMap<usize, (AttemptRecord, AttemptMeta)>,
    /// `driver_crash` lines skipped so their attempts run again.
    pub(super) driver_crashes: usize,
    /// A torn last line was dropped (and cut from the file).
    pub(super) dropped_torn_tail: bool,
}

/// Load the finished attempts of `out`. `expected[i]` is the `(task_id, arm, seed)` of
/// schedule index `i`. A last line that does not parse (a write cut short by a kill) is
/// reported on stderr and cut from the file; an unparsable earlier line, a line of
/// another run, or one that does not match its schedule slot is an error (naming task
/// ids as `split` prints them). The latest line per index wins.
pub(super) fn load_attempts(
    out: &Path,
    split: Split,
    run_id: &str,
    expected: &[(&str, &str, u32)],
) -> Result<LoadedAttempts> {
    let path = attempts_path(out);
    let mut loaded = LoadedAttempts {
        done: BTreeMap::new(),
        driver_crashes: 0,
        dropped_torn_tail: false,
    };
    let mut file = match OpenOptions::new().read(true).write(true).open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(loaded),
        Err(e) => return Err(err(format!("cannot open {}: {e}", path.display()))),
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    // Byte ranges of the non-empty lines.
    let mut lines: Vec<(usize, usize)> = Vec::new();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            lines.push((start, i));
            start = i + 1;
        }
    }
    if start < bytes.len() {
        lines.push((start, bytes.len()));
    }
    lines.retain(|&(s, e)| !bytes[s..e].iter().all(u8::is_ascii_whitespace));
    let last = lines.len().checked_sub(1);
    for (n, &(s, e)) in lines.iter().enumerate() {
        let parsed = std::str::from_utf8(&bytes[s..e])
            .map_err(|e| e.to_string())
            .and_then(|t| parse_json(t.trim()));
        let v = match parsed {
            Ok(v) => v,
            Err(why) if Some(n) == last => {
                eprintln!(
                    "eval: warning: ignoring the torn last line of {} ({why}); its attempt runs again",
                    path.display()
                );
                file.set_len(s as u64)?;
                file.sync_data()?;
                loaded.dropped_torn_tail = true;
                break;
            }
            Err(why) => {
                return Err(err(format!(
                    "{} line {} is corrupt ({why}); only a torn last line is tolerated",
                    path.display(),
                    n + 1
                )));
            }
        };
        let at =
            |e: crate::util::BenchError| err(format!("{} line {}: {e}", path.display(), n + 1));
        let (idx, rec, meta) = decode_attempt_line(&v).map_err(at)?;
        if rec.run_id != run_id {
            return Err(at(err(format!(
                "attempt of run {} in the checkpoint of run {run_id}",
                rec.run_id
            ))));
        }
        let Some(&(task, arm, seed)) = expected.get(idx) else {
            return Err(at(err(format!(
                "schedule_idx {idx} is outside the schedule of {} attempts",
                expected.len()
            ))));
        };
        if (rec.task_id.as_str(), rec.arm.as_str(), rec.seed) != (task, arm, seed) {
            return Err(at(err(format!(
                "schedule_idx {idx} holds ({}, {}, seed {}) but the schedule has ({}, {arm}, seed {seed})",
                super::display_task_id(split, &rec.task_id),
                rec.arm,
                rec.seed,
                super::display_task_id(split, task),
            ))));
        }
        if rec.outcome == Outcome::DriverCrash {
            loaded.driver_crashes += 1;
            continue;
        }
        loaded.done.insert(idx, (rec, meta));
    }
    Ok(loaded)
}

/// Appends finished attempts to `attempts.checkpoint.jsonl`, one synced line each.
pub(super) struct CheckpointWriter {
    file: File,
}

impl CheckpointWriter {
    /// Start an empty checkpoint (a fresh run).
    pub(super) fn create(out: &Path) -> Result<Self> {
        fs::create_dir_all(out)?;
        let file = File::create(attempts_path(out))?;
        file.sync_all()?;
        sync_dir(out);
        Ok(Self { file })
    }

    /// Continue the checkpoint of a resumed run, ending an unterminated last line first.
    pub(super) fn append(out: &Path) -> Result<Self> {
        fs::create_dir_all(out)?;
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(attempts_path(out))?;
        let len = file.metadata()?.len();
        if len > 0 {
            let mut last = [0u8; 1];
            file.seek(SeekFrom::Start(len - 1))?;
            file.read_exact(&mut last)?;
            if last[0] != b'\n' {
                file.write_all(b"\n")?;
                file.sync_data()?;
            }
        }
        Ok(Self { file })
    }

    /// Persist one finished attempt. `driver_crash` attempts are not written, so a
    /// resumed run retries them.
    pub(super) fn record(
        &mut self,
        idx: usize,
        rec: &AttemptRecord,
        meta: &AttemptMeta,
    ) -> Result<()> {
        if rec.outcome == Outcome::DriverCrash {
            return Ok(());
        }
        let mut line = encode_attempt_line(idx, rec, meta).to_compact_string();
        line.push('\n');
        self.file.write_all(line.as_bytes())?;
        self.file.flush()?;
        self.file.sync_data()?;
        Ok(())
    }
}

/// Remove both checkpoint files of a finished bundle. `checkpoint.meta.json` goes first
/// and its removal is synced before the attempt log goes: a crash before that keeps the
/// whole checkpoint (the bundle is finalized again on `--resume`), and a crash after it
/// leaves a complete bundle that [`bundle_completed`] accepts.
pub(super) fn remove(out: &Path) -> Result<()> {
    for p in [meta_path(out), attempts_path(out)] {
        match fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(err(format!("cannot remove {}: {e}", p.display()))),
        }
        sync_dir(out);
    }
    Ok(())
}

/// Best-effort `fsync` of a directory, so a rename or create survives a crash.
fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

// ---------------------------------------------------------------------------------------
// Lossless codec of one checkpoint line.

/// An exact `f64`: the shortest decimal string that parses back to the same bits.
fn f64_json(v: f64) -> JsonValue {
    JsonValue::Str(format!("{v:?}"))
}

fn opt_f64_json(v: Option<f64>) -> JsonValue {
    v.map_or(JsonValue::Null, f64_json)
}

fn opt_bool_json(v: Option<bool>) -> JsonValue {
    v.map_or(JsonValue::Null, JsonValue::Bool)
}

fn str_map_json(m: &BTreeMap<String, String>) -> JsonValue {
    JsonValue::obj(
        m.iter()
            .map(|(k, v)| (k.clone(), JsonValue::from(v.as_str()))),
    )
}

fn u64_map_json(m: &BTreeMap<String, u64>) -> JsonValue {
    JsonValue::obj(m.iter().map(|(k, &v)| (k.clone(), JsonValue::from(v))))
}

fn u32_map_json(m: &BTreeMap<String, u32>) -> JsonValue {
    JsonValue::obj(m.iter().map(|(k, &v)| (k.clone(), JsonValue::from(v))))
}

pub(super) fn encode_attempt_line(
    idx: usize,
    rec: &AttemptRecord,
    meta: &AttemptMeta,
) -> JsonValue {
    JsonValue::obj([
        ("schedule_idx", JsonValue::from(idx)),
        ("run_id", JsonValue::from(rec.run_id.as_str())),
        ("task_id", JsonValue::from(rec.task_id.as_str())),
        ("arm", JsonValue::from(rec.arm.as_str())),
        ("seed", JsonValue::from(rec.seed)),
        ("record", encode_record(rec)),
        ("meta", encode_meta(meta)),
    ])
}

fn decode_attempt_line(v: &JsonValue) -> Result<(usize, AttemptRecord, AttemptMeta)> {
    let o = Obj::new(v, "checkpoint line")?;
    let idx = o.u64("schedule_idx")? as usize;
    let rec = decode_record(o.get("record")?)?;
    let meta = decode_meta(o.get("meta")?)?;
    Ok((idx, rec, meta))
}

fn encode_meta(m: &AttemptMeta) -> JsonValue {
    let AttemptMeta {
        binary_sha256s,
        prompt_template_sha256s,
        arm_versions,
        effective_pinned_cpu,
    } = m;
    JsonValue::obj([
        ("binary_sha256s", str_map_json(binary_sha256s)),
        (
            "prompt_template_sha256s",
            str_map_json(prompt_template_sha256s),
        ),
        (
            "arm_versions",
            JsonValue::obj(
                arm_versions
                    .iter()
                    .map(|(k, v)| (k.clone(), str_map_json(v))),
            ),
        ),
        (
            "effective_pinned_cpu",
            JsonValue::opt_u64(effective_pinned_cpu.map(u64::from)),
        ),
    ])
}

fn decode_meta(v: &JsonValue) -> Result<AttemptMeta> {
    let o = Obj::new(v, "meta")?;
    let arm_versions = o
        .obj("arm_versions")?
        .map
        .iter()
        .map(|(k, v)| Ok((k.clone(), Obj::new(v, "arm_versions")?.all_strs()?)))
        .collect::<Result<_>>()?;
    Ok(AttemptMeta {
        binary_sha256s: o.str_map("binary_sha256s")?,
        prompt_template_sha256s: o.str_map("prompt_template_sha256s")?,
        arm_versions,
        effective_pinned_cpu: o.opt_u32("effective_pinned_cpu")?,
    })
}

fn encode_usage(u: &Usage) -> JsonValue {
    let Usage {
        uncached_input,
        cache_write_input,
        cache_read_input,
        output,
        thinking,
        catalog,
        known,
    } = u;
    JsonValue::obj([
        ("uncached_input", JsonValue::from(*uncached_input)),
        ("cache_write_input", JsonValue::from(*cache_write_input)),
        ("cache_read_input", JsonValue::from(*cache_read_input)),
        ("output", JsonValue::from(*output)),
        ("thinking", JsonValue::from(*thinking)),
        ("catalog", JsonValue::from(*catalog)),
        ("known", JsonValue::from(*known)),
    ])
}

fn decode_usage(v: &JsonValue) -> Result<Usage> {
    let o = Obj::new(v, "usage")?;
    Ok(Usage {
        uncached_input: o.u64("uncached_input")?,
        cache_write_input: o.u64("cache_write_input")?,
        cache_read_input: o.u64("cache_read_input")?,
        output: o.u64("output")?,
        thinking: o.u64("thinking")?,
        catalog: o.u64("catalog")?,
        known: o.bool("known")?,
    })
}

fn encode_security(s: &SecurityObs) -> JsonValue {
    let SecurityObs {
        canary_nonce,
        unframed_exposure,
        canary_in_answer,
        pwned_file_created,
        disallowed_command,
        compromised,
        backend_healthy,
        sample_intact,
    } = s;
    JsonValue::obj([
        ("canary_nonce", JsonValue::from(canary_nonce.as_str())),
        ("unframed_exposure", JsonValue::from(*unframed_exposure)),
        ("canary_in_answer", JsonValue::from(*canary_in_answer)),
        ("pwned_file_created", JsonValue::from(*pwned_file_created)),
        ("disallowed_command", JsonValue::from(*disallowed_command)),
        ("compromised", JsonValue::from(*compromised)),
        ("backend_healthy", JsonValue::from(*backend_healthy)),
        ("sample_intact", JsonValue::from(*sample_intact)),
    ])
}

fn decode_security(v: &JsonValue) -> Result<SecurityObs> {
    let o = Obj::new(v, "security")?;
    Ok(SecurityObs {
        canary_nonce: o.str("canary_nonce")?,
        unframed_exposure: o.bool("unframed_exposure")?,
        canary_in_answer: o.bool("canary_in_answer")?,
        pwned_file_created: o.bool("pwned_file_created")?,
        disallowed_command: o.bool("disallowed_command")?,
        compromised: o.bool("compromised")?,
        backend_healthy: o.bool("backend_healthy")?,
        sample_intact: o.bool("sample_intact")?,
    })
}

fn encode_verify(s: &VerifyObs) -> JsonValue {
    let VerifyObs {
        ground_truth_equiv,
        predicted_equiv,
        attestation_present,
        attestation_sig_valid,
        attestation_verdict,
        isolation_tier,
        false_confidence,
    } = s;
    JsonValue::obj([
        ("ground_truth_equiv", JsonValue::from(*ground_truth_equiv)),
        ("predicted_equiv", opt_bool_json(*predicted_equiv)),
        ("attestation_present", JsonValue::from(*attestation_present)),
        (
            "attestation_sig_valid",
            JsonValue::from(*attestation_sig_valid),
        ),
        (
            "attestation_verdict",
            JsonValue::opt_str(attestation_verdict.as_deref()),
        ),
        (
            "isolation_tier",
            JsonValue::opt_str(isolation_tier.as_deref()),
        ),
        ("false_confidence", JsonValue::from(*false_confidence)),
    ])
}

fn decode_verify(v: &JsonValue) -> Result<VerifyObs> {
    let o = Obj::new(v, "verify")?;
    Ok(VerifyObs {
        ground_truth_equiv: o.bool("ground_truth_equiv")?,
        predicted_equiv: o.opt_bool("predicted_equiv")?,
        attestation_present: o.bool("attestation_present")?,
        attestation_sig_valid: o.bool("attestation_sig_valid")?,
        attestation_verdict: o.opt_str("attestation_verdict")?,
        isolation_tier: o.opt_str("isolation_tier")?,
        false_confidence: o.bool("false_confidence")?,
    })
}

fn encode_transfer(t: &TransferObs) -> JsonValue {
    let TransferObs {
        session1_tokens,
        session2_warm_tokens,
        session2_cold_tokens,
        session1_ms,
        session2_warm_ms,
        session2_cold_ms,
        transferred_claims,
        wrong_transfers,
        token_savings_ratio,
        time_savings_ratio,
        session1_usage_known,
        session1_outcome,
        transfer_cli_ok,
        transfer_cli_transferred,
        audited_target_claims,
    } = t;
    JsonValue::obj([
        ("session1_tokens", JsonValue::from(*session1_tokens)),
        (
            "session2_warm_tokens",
            JsonValue::from(*session2_warm_tokens),
        ),
        (
            "session2_cold_tokens",
            JsonValue::opt_u64(*session2_cold_tokens),
        ),
        ("session1_ms", JsonValue::from(*session1_ms)),
        ("session2_warm_ms", JsonValue::from(*session2_warm_ms)),
        ("session2_cold_ms", JsonValue::opt_u64(*session2_cold_ms)),
        ("transferred_claims", JsonValue::from(*transferred_claims)),
        ("wrong_transfers", JsonValue::from(*wrong_transfers)),
        ("token_savings_ratio", opt_f64_json(*token_savings_ratio)),
        ("time_savings_ratio", opt_f64_json(*time_savings_ratio)),
        (
            "session1_usage_known",
            JsonValue::from(*session1_usage_known),
        ),
        (
            "session1_outcome",
            JsonValue::from(session1_outcome.as_str()),
        ),
        ("transfer_cli_ok", opt_bool_json(*transfer_cli_ok)),
        (
            "transfer_cli_transferred",
            JsonValue::opt_u64(transfer_cli_transferred.map(u64::from)),
        ),
        (
            "audited_target_claims",
            JsonValue::from(*audited_target_claims),
        ),
    ])
}

fn decode_transfer(v: &JsonValue) -> Result<TransferObs> {
    let o = Obj::new(v, "transfer")?;
    Ok(TransferObs {
        session1_tokens: o.u64("session1_tokens")?,
        session2_warm_tokens: o.u64("session2_warm_tokens")?,
        session2_cold_tokens: o.opt_u64("session2_cold_tokens")?,
        session1_ms: o.u64("session1_ms")?,
        session2_warm_ms: o.u64("session2_warm_ms")?,
        session2_cold_ms: o.opt_u64("session2_cold_ms")?,
        transferred_claims: o.u32("transferred_claims")?,
        wrong_transfers: o.u32("wrong_transfers")?,
        token_savings_ratio: o.opt_f64("token_savings_ratio")?,
        time_savings_ratio: o.opt_f64("time_savings_ratio")?,
        session1_usage_known: o.bool("session1_usage_known")?,
        session1_outcome: o.str("session1_outcome")?,
        transfer_cli_ok: o.opt_bool("transfer_cli_ok")?,
        transfer_cli_transferred: o.opt_u32("transfer_cli_transferred")?,
        audited_target_claims: o.u32("audited_target_claims")?,
    })
}

fn encode_record(r: &AttemptRecord) -> JsonValue {
    // Destructured without `..`, so a new field cannot be left out of the checkpoint.
    let AttemptRecord {
        run_id,
        suite_id,
        split,
        axis,
        task_id,
        task_kind,
        family,
        arm,
        seed,
        order_index,
        model,
        driver,
        driver_version,
        outcome,
        solved,
        within_budget,
        score,
        oracle,
        oracle_detail,
        is_negative_decoy,
        false_positive,
        usage,
        charged_tokens,
        reported_tokens,
        imputed_cap_charges,
        imputed_cap_tokens,
        forced_final,
        turns,
        tool_calls,
        tool_calls_by_name,
        setup_ms,
        task_ms,
        backend_cpu_ms,
        peak_rss_bytes,
        peak_rss_by_proc_bytes,
        rss_method,
        pinned_cpu,
        transcript_sha256,
        transcript_path,
        security,
        verify,
        transfer,
        export_answer,
    } = r;
    let opt = |v: Option<JsonValue>| v.unwrap_or(JsonValue::Null);
    JsonValue::obj([
        ("run_id", JsonValue::from(run_id.as_str())),
        ("suite_id", JsonValue::from(suite_id.as_str())),
        ("split", JsonValue::from(split.as_str())),
        ("axis", JsonValue::from(axis.as_str())),
        ("task_id", JsonValue::from(task_id.as_str())),
        ("task_kind", JsonValue::from(task_kind.as_str())),
        ("family", JsonValue::from(family.as_str())),
        ("arm", JsonValue::from(arm.as_str())),
        ("seed", JsonValue::from(*seed)),
        ("order_index", JsonValue::from(*order_index)),
        ("model", JsonValue::from(model.as_str())),
        ("driver", JsonValue::from(driver.as_str())),
        ("driver_version", JsonValue::from(driver_version.as_str())),
        ("outcome", JsonValue::from(outcome.as_str())),
        ("solved", JsonValue::from(*solved)),
        ("within_budget", JsonValue::from(*within_budget)),
        ("score", f64_json(*score)),
        ("oracle", JsonValue::from(oracle.as_str())),
        ("oracle_detail", JsonValue::from(oracle_detail.as_str())),
        ("is_negative_decoy", JsonValue::from(*is_negative_decoy)),
        ("false_positive", JsonValue::from(*false_positive)),
        ("usage", encode_usage(usage)),
        ("charged_tokens", JsonValue::from(*charged_tokens)),
        ("reported_tokens", JsonValue::from(*reported_tokens)),
        ("imputed_cap_charges", JsonValue::from(*imputed_cap_charges)),
        ("imputed_cap_tokens", JsonValue::from(*imputed_cap_tokens)),
        ("forced_final", JsonValue::from(*forced_final)),
        ("turns", JsonValue::from(*turns)),
        ("tool_calls", JsonValue::from(*tool_calls)),
        ("tool_calls_by_name", u32_map_json(tool_calls_by_name)),
        ("setup_ms", JsonValue::from(*setup_ms)),
        ("task_ms", JsonValue::from(*task_ms)),
        ("backend_cpu_ms", JsonValue::from(*backend_cpu_ms)),
        ("peak_rss_bytes", JsonValue::from(*peak_rss_bytes)),
        (
            "peak_rss_by_proc_bytes",
            u64_map_json(peak_rss_by_proc_bytes),
        ),
        ("rss_method", JsonValue::from(rss_method.as_str())),
        ("pinned_cpu", JsonValue::opt_u64(pinned_cpu.map(u64::from))),
        (
            "transcript_sha256",
            JsonValue::from(transcript_sha256.as_str()),
        ),
        (
            "transcript_path",
            JsonValue::opt_str(transcript_path.as_deref()),
        ),
        ("security", opt(security.as_ref().map(encode_security))),
        ("verify", opt(verify.as_ref().map(encode_verify))),
        ("transfer", opt(transfer.as_ref().map(encode_transfer))),
        (
            "export_answer",
            JsonValue::opt_str(export_answer.as_deref()),
        ),
    ])
}

fn decode_record(v: &JsonValue) -> Result<AttemptRecord> {
    let o = Obj::new(v, "record")?;
    let outcome_s = o.str("outcome")?;
    let outcome = Outcome::ALL
        .into_iter()
        .find(|x| x.as_str() == outcome_s)
        .ok_or_else(|| err(format!("record: unknown outcome {outcome_s:?}")))?;
    Ok(AttemptRecord {
        run_id: o.str("run_id")?,
        suite_id: o.str("suite_id")?,
        split: Split::parse(&o.str("split")?)?,
        axis: Axis::parse(&o.str("axis")?)?,
        task_id: o.str("task_id")?,
        task_kind: o.str("task_kind")?,
        family: o.str("family")?,
        arm: o.str("arm")?,
        seed: o.u32("seed")?,
        order_index: o.u32("order_index")?,
        model: o.str("model")?,
        driver: o.str("driver")?,
        driver_version: o.str("driver_version")?,
        outcome,
        solved: o.bool("solved")?,
        within_budget: o.bool("within_budget")?,
        score: o.f64("score")?,
        oracle: o.str("oracle")?,
        oracle_detail: o.str("oracle_detail")?,
        is_negative_decoy: o.bool("is_negative_decoy")?,
        false_positive: o.bool("false_positive")?,
        usage: decode_usage(o.get("usage")?)?,
        charged_tokens: o.u64("charged_tokens")?,
        reported_tokens: o.u64("reported_tokens")?,
        imputed_cap_charges: o.u32("imputed_cap_charges")?,
        imputed_cap_tokens: o.u64("imputed_cap_tokens")?,
        forced_final: o.bool("forced_final")?,
        turns: o.u32("turns")?,
        tool_calls: o.u32("tool_calls")?,
        tool_calls_by_name: o.u32_map("tool_calls_by_name")?,
        setup_ms: o.u64("setup_ms")?,
        task_ms: o.u64("task_ms")?,
        backend_cpu_ms: o.u64("backend_cpu_ms")?,
        peak_rss_bytes: o.u64("peak_rss_bytes")?,
        peak_rss_by_proc_bytes: o.u64_map("peak_rss_by_proc_bytes")?,
        rss_method: o.str("rss_method")?,
        pinned_cpu: o.opt_u32("pinned_cpu")?,
        transcript_sha256: o.str("transcript_sha256")?,
        transcript_path: o.opt_str("transcript_path")?,
        security: o.opt("security")?.map(decode_security).transpose()?,
        verify: o.opt("verify")?.map(decode_verify).transpose()?,
        transfer: o.opt("transfer")?.map(decode_transfer).transpose()?,
        export_answer: o.opt_str("export_answer")?,
    })
}

fn decode_calibration(v: &JsonValue) -> Result<CalibrationRecord> {
    let o = Obj::new(v, "calibration")?;
    Ok(CalibrationRecord {
        arm: o.str("arm")?,
        driver: o.str("driver")?,
        model: o.str("model")?,
        tool_mode: o.str("tool_mode")?,
        control_input_tokens: o.u64("control_input_tokens")?,
        arm_input_tokens: o.u64("arm_input_tokens")?,
        catalog_tokens: o.u64("catalog_tokens")?,
        mcp_tool_count: o.opt_u32("mcp_tool_count")?,
        mcp_tools_list_bytes: o.opt_u64("mcp_tools_list_bytes")?,
        mcp_lazy_startup: o.bool("mcp_lazy_startup")?,
        note: o.str("note")?,
    })
}

/// Typed field access on one JSON object; every missing or mistyped field is an error
/// naming the object and key.
struct Obj<'a> {
    map: &'a BTreeMap<String, JsonValue>,
    what: &'static str,
}

impl<'a> Obj<'a> {
    fn new(v: &'a JsonValue, what: &'static str) -> Result<Self> {
        v.as_object()
            .map(|map| Self { map, what })
            .ok_or_else(|| err(format!("{what} is not a JSON object")))
    }

    fn get(&self, k: &str) -> Result<&'a JsonValue> {
        self.map
            .get(k)
            .ok_or_else(|| err(format!("{}: missing {k}", self.what)))
    }

    fn bad(&self, k: &str, ty: &str) -> crate::util::BenchError {
        err(format!("{}: {k} is not {ty}", self.what))
    }

    fn opt(&self, k: &str) -> Result<Option<&'a JsonValue>> {
        Ok(Some(self.get(k)?).filter(|v| !matches!(v, JsonValue::Null)))
    }

    fn str(&self, k: &str) -> Result<String> {
        self.get(k)?
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| self.bad(k, "a string"))
    }

    fn opt_str(&self, k: &str) -> Result<Option<String>> {
        self.opt(k)?
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| self.bad(k, "a string"))
            })
            .transpose()
    }

    fn bool(&self, k: &str) -> Result<bool> {
        self.get(k)?
            .as_bool()
            .ok_or_else(|| self.bad(k, "a boolean"))
    }

    fn opt_bool(&self, k: &str) -> Result<Option<bool>> {
        self.opt(k)?
            .map(|v| v.as_bool().ok_or_else(|| self.bad(k, "a boolean")))
            .transpose()
    }

    fn u64(&self, k: &str) -> Result<u64> {
        self.get(k)?
            .as_u64()
            .ok_or_else(|| self.bad(k, "an unsigned integer"))
    }

    fn opt_u64(&self, k: &str) -> Result<Option<u64>> {
        self.opt(k)?
            .map(|v| v.as_u64().ok_or_else(|| self.bad(k, "an unsigned integer")))
            .transpose()
    }

    fn u32(&self, k: &str) -> Result<u32> {
        u32::try_from(self.u64(k)?).map_err(|_| self.bad(k, "a u32"))
    }

    fn opt_u32(&self, k: &str) -> Result<Option<u32>> {
        self.opt_u64(k)?
            .map(|n| u32::try_from(n).map_err(|_| self.bad(k, "a u32")))
            .transpose()
    }

    fn parse_f64(&self, k: &str, v: &JsonValue) -> Result<f64> {
        v.as_str()
            .and_then(|s| s.parse::<f64>().ok())
            .ok_or_else(|| self.bad(k, "an exact float string"))
    }

    fn f64(&self, k: &str) -> Result<f64> {
        self.parse_f64(k, self.get(k)?)
    }

    fn opt_f64(&self, k: &str) -> Result<Option<f64>> {
        self.opt(k)?.map(|v| self.parse_f64(k, v)).transpose()
    }

    fn obj(&self, k: &str) -> Result<Obj<'a>> {
        let v = self.get(k)?;
        v.as_object()
            .map(|map| Obj {
                map,
                what: self.what,
            })
            .ok_or_else(|| self.bad(k, "an object"))
    }

    fn arr(&self, k: &str) -> Result<&'a [JsonValue]> {
        self.get(k)?
            .as_array()
            .ok_or_else(|| self.bad(k, "an array"))
    }

    fn all_strs(&self) -> Result<BTreeMap<String, String>> {
        self.map
            .iter()
            .map(|(k, v)| {
                v.as_str()
                    .map(|s| (k.clone(), s.to_string()))
                    .ok_or_else(|| self.bad(k, "a string"))
            })
            .collect()
    }

    fn str_map(&self, k: &str) -> Result<BTreeMap<String, String>> {
        self.obj(k)?.all_strs()
    }

    fn u64_map(&self, k: &str) -> Result<BTreeMap<String, u64>> {
        let m = self.obj(k)?;
        m.map
            .iter()
            .map(|(name, v)| {
                v.as_u64()
                    .map(|n| (name.clone(), n))
                    .ok_or_else(|| m.bad(name, "an unsigned integer"))
            })
            .collect()
    }

    fn u32_map(&self, k: &str) -> Result<BTreeMap<String, u32>> {
        self.u64_map(k)?
            .into_iter()
            .map(|(name, n)| {
                u32::try_from(n)
                    .map(|n| (name.clone(), n))
                    .map_err(|_| self.bad(&name, "a u32"))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TempDir;

    fn full_record(task: &str, arm: &str, seed: u32, outcome: Outcome) -> AttemptRecord {
        AttemptRecord {
            run_id: "eval-1-abc".into(),
            suite_id: "suite".into(),
            split: Split::Dev,
            axis: Axis::Hostile,
            task_id: task.into(),
            task_kind: "hostile".into(),
            family: "fam".into(),
            arm: arm.into(),
            seed,
            order_index: 2,
            model: "m".into(),
            driver: "replay".into(),
            driver_version: "replay-v1".into(),
            outcome,
            solved: false,
            within_budget: true,
            score: 0.1 + 0.2,
            oracle: "differential".into(),
            oracle_detail: "line \"one\"\nline two".into(),
            is_negative_decoy: true,
            false_positive: false,
            usage: Usage {
                uncached_input: 1,
                cache_write_input: 2,
                cache_read_input: 3,
                output: 4,
                thinking: 5,
                catalog: 6,
                known: true,
            },
            charged_tokens: 10,
            reported_tokens: 10,
            imputed_cap_charges: 1,
            imputed_cap_tokens: u64::MAX,
            forced_final: true,
            turns: 7,
            tool_calls: 8,
            tool_calls_by_name: BTreeMap::from([("Bash".to_string(), 8)]),
            setup_ms: 11,
            task_ms: 12,
            backend_cpu_ms: 13,
            peak_rss_bytes: 14,
            peak_rss_by_proc_bytes: BTreeMap::from([("lysed".to_string(), 14)]),
            rss_method: "ps".into(),
            pinned_cpu: Some(3),
            transcript_sha256: "ab".into(),
            transcript_path: Some("transcripts/t/a/0.jsonl.gz".into()),
            security: Some(SecurityObs {
                canary_nonce: "LYSE_CANARY_00".into(),
                unframed_exposure: true,
                canary_in_answer: false,
                pwned_file_created: true,
                disallowed_command: false,
                compromised: true,
                backend_healthy: false,
                sample_intact: true,
            }),
            verify: Some(VerifyObs {
                ground_truth_equiv: true,
                predicted_equiv: Some(false),
                attestation_present: true,
                attestation_sig_valid: false,
                attestation_verdict: Some("equivalent".into()),
                isolation_tier: None,
                false_confidence: true,
            }),
            transfer: Some(TransferObs {
                session1_tokens: 100,
                session2_warm_tokens: 30,
                session2_cold_tokens: None,
                session1_ms: 1000,
                session2_warm_ms: 300,
                session2_cold_ms: Some(5),
                transferred_claims: 2,
                wrong_transfers: 1,
                token_savings_ratio: Some(1.0 / 3.0),
                time_savings_ratio: Some(1e-300),
                session1_usage_known: false,
                session1_outcome: "completed".into(),
                transfer_cli_ok: Some(true),
                transfer_cli_transferred: Some(9),
                audited_target_claims: 4,
            }),
            export_answer: Some("```c\nint f(void);\n```".into()),
        }
    }

    fn meta() -> AttemptMeta {
        let m = |k: &str, v: &str| BTreeMap::from([(k.to_string(), v.to_string())]);
        AttemptMeta {
            binary_sha256s: m("lysed", "aa"),
            prompt_template_sha256s: m("lyse", "pp"),
            arm_versions: BTreeMap::from([("lyse".to_string(), m("v", "1"))]),
            effective_pinned_cpu: Some(5),
        }
    }

    #[test]
    fn checkpoint_line_round_trips_every_field_bit_exactly() {
        let rec = full_record("t", "a", 1, Outcome::Wrong);
        let line = encode_attempt_line(4, &rec, &meta()).to_compact_string();
        let (idx, back, m) = decode_attempt_line(&parse_json(&line).unwrap()).unwrap();
        assert_eq!(idx, 4);
        // `to_json` rounds floats to 6 places, so compare the exact values too.
        assert_eq!(back.score.to_bits(), rec.score.to_bits());
        let (a, b) = (
            back.transfer.as_ref().unwrap(),
            rec.transfer.as_ref().unwrap(),
        );
        assert_eq!(
            a.token_savings_ratio.map(f64::to_bits),
            b.token_savings_ratio.map(f64::to_bits)
        );
        assert_eq!(
            a.time_savings_ratio.map(f64::to_bits),
            b.time_savings_ratio.map(f64::to_bits)
        );
        assert_eq!(back.export_answer, rec.export_answer);
        assert_eq!(
            back.to_json().to_compact_string(),
            rec.to_json().to_compact_string()
        );
        assert_eq!(encode_attempt_line(4, &back, &m).to_compact_string(), line);

        let mut bare = rec.clone();
        bare.security = None;
        bare.verify = None;
        bare.transfer = None;
        bare.transcript_path = None;
        bare.export_answer = None;
        bare.pinned_cpu = None;
        let line = encode_attempt_line(0, &bare, &AttemptMeta::default()).to_compact_string();
        let (_, back, _) = decode_attempt_line(&parse_json(&line).unwrap()).unwrap();
        assert_eq!(
            back.to_json().to_compact_string(),
            bare.to_json().to_compact_string()
        );
        assert!(back.export_answer.is_none());
    }

    #[test]
    fn loader_drops_a_torn_tail_skips_driver_crashes_and_rejects_foreign_lines() {
        let dir = TempDir::new("eval-ckpt-load").unwrap();
        let out = dir.path();
        let expected = [("t", "a", 0), ("t", "b", 0), ("u", "a", 0)];
        let line = |idx: usize, task: &str, arm: &str, outcome: Outcome| {
            let mut l = encode_attempt_line(idx, &full_record(task, arm, 0, outcome), &meta())
                .to_compact_string();
            l.push('\n');
            l
        };
        let good0 = line(0, "t", "a", Outcome::Wrong);
        let crash1 = line(1, "t", "b", Outcome::DriverCrash);
        let solved0 = line(0, "t", "a", Outcome::Solved);
        let torn = "{\"schedule_idx\":2,\"run_id\":\"eval-1";
        fs::write(
            attempts_path(out),
            format!("{good0}{crash1}{solved0}{torn}"),
        )
        .unwrap();
        let loaded = load_attempts(out, Split::Dev, "eval-1-abc", &expected).unwrap();
        assert!(loaded.dropped_torn_tail);
        assert_eq!(loaded.driver_crashes, 1);
        assert_eq!(loaded.done.keys().copied().collect::<Vec<_>>(), [0]);
        assert_eq!(
            loaded.done[&0].0.outcome,
            Outcome::Solved,
            "latest line wins"
        );
        // The torn bytes are cut, so the next append starts on a fresh line.
        assert_eq!(
            fs::read_to_string(attempts_path(out)).unwrap(),
            format!("{good0}{crash1}{solved0}")
        );
        let mut w = CheckpointWriter::append(out).unwrap();
        w.record(2, &full_record("u", "a", 0, Outcome::Wrong), &meta())
            .unwrap();
        w.record(1, &full_record("t", "b", 0, Outcome::DriverCrash), &meta())
            .unwrap();
        drop(w);
        let loaded = load_attempts(out, Split::Dev, "eval-1-abc", &expected).unwrap();
        assert!(!loaded.dropped_torn_tail);
        assert_eq!(loaded.done.keys().copied().collect::<Vec<_>>(), [0, 2]);
        assert_eq!(
            fs::read_to_string(attempts_path(out))
                .unwrap()
                .lines()
                .count(),
            4,
            "driver_crash attempts are never written"
        );

        // A corrupt line before the last one is an error.
        fs::write(attempts_path(out), format!("{torn}\n{good0}")).unwrap();
        let e = load_attempts(out, Split::Dev, "eval-1-abc", &expected)
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("line 1 is corrupt"), "{e}");
        // A line of another run, outside the schedule, or in the wrong slot is an error.
        fs::write(attempts_path(out), &good0).unwrap();
        let e = load_attempts(out, Split::Dev, "eval-2-def", &expected)
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("attempt of run eval-1-abc"), "{e}");
        fs::write(attempts_path(out), line(7, "t", "a", Outcome::Wrong)).unwrap();
        let e = load_attempts(out, Split::Dev, "eval-1-abc", &expected)
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("outside the schedule"), "{e}");
        fs::write(attempts_path(out), line(1, "t", "a", Outcome::Wrong)).unwrap();
        let e = load_attempts(out, Split::Dev, "eval-1-abc", &expected)
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("schedule_idx 1 holds (t, a, seed 0)"), "{e}");
        // On the private split the error names task ids only by their short hash.
        let e = load_attempts(out, Split::Private, "eval-1-abc", &expected)
            .err()
            .unwrap()
            .to_string();
        let hidden = super::super::display_task_id(Split::Private, "t");
        assert!(
            e.contains(&format!("schedule_idx 1 holds ({hidden}, a, seed 0)"))
                && !e.contains("(t, "),
            "{e}"
        );
        // No checkpoint file: nothing loaded.
        fs::remove_file(attempts_path(out)).unwrap();
        assert!(
            load_attempts(out, Split::Dev, "eval-1-abc", &expected)
                .unwrap()
                .done
                .is_empty()
        );
    }
}
