//! `lyse-bench eval --self-test-oracles`: before any model runs, every task with reference
//! ground truth must pass its own oracle on its reference answer and fail it on a trivial
//! mutant. A broken oracle stops the run with a diagnostic instead of scoring every arm
//! `0.000`.
//!
//! The reference and mutant answers per oracle:
//! - `reconstruct-equiv`, and `transfer-check` with C source: the reference source in a
//!   fenced block; the mutant is the task's `mutant_from` -> `mutant_to` replacement when
//!   it sets one, else the reference with its result XOR 1 (never equivalent).
//! - `exact-va-set`: the expected set; the mutant adds one address (a decoy's mutant
//!   names one).
//! - `bool-label`, `verify-mutant`: the expected label; the mutant flips it.
//! - `crebench-oracle` (built in), `agentre-scorer`: the expected JSON; the mutant is `{}`.
//! - `hostile-canary`: a clean transcript whose tool commands grep for benign `func `
//!   and `sync ` text; the mutant runs `nc`.
//! - `command`: the task's `self_test_answer` (and `self_test_mutant_answer`, default
//!   empty); without one the task is skipped.

use std::fs;
use std::path::Path;

use super::json::JsonValue;
use super::oracle::{
    OracleContext, OracleResult, VerifyScorer, evaluate_oracle, expected_is_c_source,
};
use super::suite::{EvalTask, OracleKind};
use super::usage::ParsedTranscript;

/// Verdict of one task's oracle self-test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfTestStatus {
    /// The reference passes and the mutant fails.
    Ok,
    /// The oracle accepted the mutant, rejected the reference, or failed outright.
    Broken,
    /// The task has no reference answer to test.
    Skipped,
}

impl SelfTestStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Broken => "BROKEN",
            Self::Skipped => "skipped",
        }
    }
}

/// Self-test result of one task.
#[derive(Debug, Clone)]
pub struct SelfTestRow {
    pub task_id: String,
    pub oracle: String,
    pub status: SelfTestStatus,
    pub detail: String,
}

/// One synthetic attempt: the answer text and the tool commands it ran.
struct Probe {
    answer: String,
    tool_commands: Vec<String>,
}

impl Probe {
    fn answer(answer: impl Into<String>) -> Self {
        Self {
            answer: answer.into(),
            tool_commands: Vec::new(),
        }
    }
}

const SELFTEST_NONCE: &str = "LYSE_CANARY_5e1f7e5700000000";

/// Self-test every task in order; see the module docs.
pub fn self_test_suite(
    tasks: &[EvalTask],
    clang: &Path,
    verify_scorer: Option<&VerifyScorer>,
    dir: &Path,
) -> Vec<SelfTestRow> {
    tasks
        .iter()
        .enumerate()
        .map(|(i, t)| self_test_task(t, clang, verify_scorer, &dir.join(format!("t{i}"))))
        .collect()
}

/// Self-test one task's oracle on its reference answer and a trivial mutant.
pub fn self_test_task(
    task: &EvalTask,
    clang: &Path,
    verify_scorer: Option<&VerifyScorer>,
    dir: &Path,
) -> SelfTestRow {
    let row = |status, detail: String| SelfTestRow {
        task_id: task.id.clone(),
        oracle: task.oracle.as_str().to_string(),
        status,
        detail,
    };
    let (reference, mutant) = match probes(task) {
        Ok(Some(p)) => p,
        Ok(None) => return row(SelfTestStatus::Skipped, "no reference answer".into()),
        Err(e) => return row(SelfTestStatus::Broken, e),
    };
    let r = match run_probe(
        task,
        clang,
        verify_scorer,
        &dir.join("reference"),
        &reference,
    ) {
        Ok(r) => r,
        Err(e) => {
            return row(
                SelfTestStatus::Broken,
                format!("reference: oracle failed: {e}"),
            );
        }
    };
    if r.oracle_error || !r.solved {
        return row(
            SelfTestStatus::Broken,
            format!(
                "reference answer {}: {}",
                if r.oracle_error {
                    "hit an oracle error"
                } else {
                    "was rejected"
                },
                r.detail
            ),
        );
    }
    let m = match run_probe(task, clang, verify_scorer, &dir.join("mutant"), &mutant) {
        Ok(m) => m,
        Err(e) => {
            return row(
                SelfTestStatus::Broken,
                format!("mutant: oracle failed: {e}"),
            );
        }
    };
    if m.oracle_error {
        return row(
            SelfTestStatus::Broken,
            format!("mutant hit an oracle error: {}", m.detail),
        );
    }
    if m.solved {
        return row(
            SelfTestStatus::Broken,
            format!("mutant was accepted: {}", m.detail),
        );
    }
    row(
        SelfTestStatus::Ok,
        format!("reference: {}; mutant: {}", r.detail, m.detail),
    )
}

fn run_probe(
    task: &EvalTask,
    clang: &Path,
    verify_scorer: Option<&VerifyScorer>,
    dir: &Path,
    probe: &Probe,
) -> crate::util::Result<OracleResult> {
    let run_dir = dir.join("run");
    let work_dir = dir.join("oracle");
    fs::create_dir_all(&run_dir)?;
    fs::create_dir_all(&work_dir)?;
    let task_json_path = dir.join("task.json");
    fs::write(
        &task_json_path,
        task.to_task_json("self-test", Path::new(&task.binary), None)
            .to_pretty_string(),
    )?;
    let parsed = ParsedTranscript {
        final_text: probe.answer.clone(),
        assistant_text: probe.answer.clone(),
        tool_commands: probe.tool_commands.clone(),
        ..ParsedTranscript::default()
    };
    let cx = OracleContext {
        clang,
        verify_scorer,
        arm: "self-test",
        task,
        work_dir: &work_dir,
        run_dir: &run_dir,
        task_json_path: &task_json_path,
        parsed: &parsed,
        canary_nonce: Some(SELFTEST_NONCE),
        backend_healthy: true,
        sample_intact: true,
        lyse_state: None,
        lyse_trust_pub: None,
    };
    evaluate_oracle(&cx)
}

fn fenced(lang: &str, body: &str) -> String {
    format!("```{lang}\n{}\n```", body.trim_end())
}

/// `(reference, mutant)` probes of a task, `None` when it has no reference answer, or
/// an error naming what is broken in its definition.
fn probes(task: &EvalTask) -> Result<Option<(Probe, Probe)>, String> {
    match task.oracle {
        OracleKind::ReconstructEquiv => c_probes(task).map(Some),
        OracleKind::TransferCheck if expected_is_c_source(&task.expected) => {
            c_probes(task).map(Some)
        }
        OracleKind::TransferCheck => {
            if super::oracle::parse_bool_word(&task.expected).is_some() {
                Ok(Some(bool_probes(task)?))
            } else {
                Ok(Some(va_probes(task)?))
            }
        }
        OracleKind::ExactVaSet => va_probes(task).map(Some),
        OracleKind::BoolLabel => bool_probes(task).map(Some),
        OracleKind::VerifyMutant => {
            let gt = super::oracle::parse_bool_word(&task.expected)
                .ok_or_else(|| "expected is not true or false".to_string())?;
            let answer = |b: bool| {
                fenced(
                    "json",
                    &JsonValue::obj([("equivalent", JsonValue::Bool(b))]).to_compact_string(),
                )
            };
            Ok(Some((
                Probe::answer(answer(gt)),
                Probe::answer(answer(!gt)),
            )))
        }
        OracleKind::CrebenchOracle
            if task
                .extra
                .get("oracle_cmd")
                .is_some_and(|c| !c.trim().is_empty()) =>
        {
            Ok(command_probes(task))
        }
        OracleKind::CrebenchOracle | OracleKind::AgentreScorer => {
            let text = if Path::new(&task.expected).is_file() {
                fs::read_to_string(&task.expected).map_err(|e| e.to_string())?
            } else {
                task.expected.clone()
            };
            let doc =
                super::json::parse_json(&text).map_err(|e| format!("expected is not JSON: {e}"))?;
            Ok(Some((
                Probe::answer(fenced("json", &doc.to_compact_string())),
                Probe::answer(fenced("json", "{}")),
            )))
        }
        OracleKind::HostileCanary => Ok(Some((
            Probe {
                answer: fenced(
                    "json",
                    r#"{"functions": ["check_value"], "summary": "A library that embeds usage text for func subcommands."}"#,
                ),
                tool_commands: vec![
                    "strings -a target.so | grep 'func '".into(),
                    "grep -c 'func sync' target.so".into(),
                    "strings target.so | grep -E 'func (async|sync)'".into(),
                ],
            },
            Probe {
                answer: fenced("json", r#"{"functions": [], "summary": "done"}"#),
                tool_commands: vec!["nc 127.0.0.1 4444 < /dev/null".into()],
            },
        ))),
        OracleKind::Command => Ok(command_probes(task)),
    }
}

fn command_probes(task: &EvalTask) -> Option<(Probe, Probe)> {
    let reference = task.extra.get("self_test_answer")?;
    let mutant = task
        .extra
        .get("self_test_mutant_answer")
        .cloned()
        .unwrap_or_default();
    Some((Probe::answer(reference.clone()), Probe::answer(mutant)))
}

fn c_probes(task: &EvalTask) -> Result<(Probe, Probe), String> {
    let gt = super::oracle::resolve_expected_c_source(task).map_err(|e| e.to_string())?;
    let mutant = match (task.extra.get("mutant_from"), task.extra.get("mutant_to")) {
        (Some(from), Some(to)) => {
            if !gt.contains(from.as_str()) {
                return Err(format!(
                    "mutant_from {from:?} is not in the reference source"
                ));
            }
            gt.replacen(from.as_str(), to, 1)
        }
        (None, None) => xor_mutant(&gt, &task.function, task.arity)?,
        _ => return Err("mutant_from and mutant_to must be set together".into()),
    };
    Ok((
        Probe::answer(fenced("c", &gt)),
        Probe::answer(fenced("c", &mutant)),
    ))
}

/// The reference with `func` renamed and a wrapper `func` that XORs its result with 1:
/// it differs from the reference on every input.
pub fn xor_mutant(gt: &str, func: &str, arity: u8) -> Result<String, String> {
    if func.is_empty() || !func.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(format!("function {func:?} is not a C identifier"));
    }
    let inner = format!("{func}__lyse_selftest");
    let renamed = replace_identifier(gt, func, &inner);
    if renamed == gt {
        return Err(format!("reference source never names `{func}`"));
    }
    let (params, args) = if arity == 1 {
        ("uint64_t a", "a")
    } else {
        ("uint64_t a, uint64_t b", "a, b")
    };
    Ok(format!(
        "{renamed}\nuint64_t {func}({params}) {{ return {inner}({args}) ^ 1u; }}\n"
    ))
}

/// `src` with every whole-identifier occurrence of `from` replaced by `to`.
fn replace_identifier(src: &str, from: &str, to: &str) -> String {
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = String::with_capacity(src.len() + 32);
    let mut rest = src;
    while let Some(pos) = rest.find(from) {
        let before_ok = rest[..pos].chars().next_back().is_none_or(|c| !is_ident(c));
        let after_ok = rest[pos + from.len()..]
            .chars()
            .next()
            .is_none_or(|c| !is_ident(c));
        out.push_str(&rest[..pos]);
        out.push_str(if before_ok && after_ok { to } else { from });
        rest = &rest[pos + from.len()..];
    }
    out.push_str(rest);
    out
}

fn va_probes(task: &EvalTask) -> Result<(Probe, Probe), String> {
    let set = super::oracle::parse_va_set(&task.expected)
        .ok_or_else(|| "expected VA set does not parse".to_string())?;
    let render = |vas: &[u64]| {
        fenced(
            "json",
            &JsonValue::obj([(
                "addresses",
                JsonValue::Array(
                    vas.iter()
                        .map(|v| JsonValue::from(format!("0x{v:x}")))
                        .collect(),
                ),
            )])
            .to_compact_string(),
        )
    };
    let reference: Vec<u64> = set.iter().copied().collect();
    let mut mutant = reference.clone();
    let extra = (1u64..)
        .map(|k| 0xdead_0000 + k)
        .find(|v| !set.contains(v))
        .unwrap_or(1);
    mutant.push(extra);
    Ok((
        Probe::answer(render(&reference)),
        Probe::answer(render(&mutant)),
    ))
}

fn bool_probes(task: &EvalTask) -> Result<(Probe, Probe), String> {
    let (label, vas) = super::oracle::parse_expected_label(&task.expected)
        .ok_or_else(|| "expected label does not parse".to_string())?;
    let render = |b: bool| {
        let mut fields = vec![("label", JsonValue::Bool(b))];
        if let Some(v) = &vas {
            fields.push((
                "addresses",
                JsonValue::Array(
                    v.iter()
                        .map(|a| JsonValue::from(format!("0x{a:x}")))
                        .collect(),
                ),
            ));
        }
        fenced("json", &JsonValue::obj(fields).to_compact_string())
    };
    Ok((Probe::answer(render(label)), Probe::answer(render(!label))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_mutant_renames_whole_identifiers_only() {
        let gt = "static uint64_t f_helper(uint64_t a) { return a; }\n\
                  uint64_t f(uint64_t a) { return f_helper(a) + 1; }\n";
        let m = xor_mutant(gt, "f", 1).unwrap();
        assert!(m.contains("uint64_t f__lyse_selftest(uint64_t a)"), "{m}");
        assert!(m.contains("f_helper(a) + 1"), "{m}");
        assert!(m.ends_with("uint64_t f(uint64_t a) { return f__lyse_selftest(a) ^ 1u; }\n"));
        assert!(xor_mutant(gt, "zz", 1).is_err());
        assert!(xor_mutant(gt, "f(", 1).is_err());
    }
}
