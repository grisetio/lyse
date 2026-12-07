//! LibAFL 0.16.1 fuzzing loop (feature `libafl-fuzz`).
//!
//! A custom [`Executor`] wraps any [`Target`] (normally the icicle-vm target)
//! and exposes the edge map through a [`StdMapObserver`]. LibAFL drives it
//! with a queue scheduler, `MaxMapFeedback` for coverage novelty, a
//! crash-or-timeout objective, and a havoc mutational stage.
//!
//! Crashes go through the same [`CrashCollector`] as the pure driver, so the
//! closed findings (signature, minimized input, tier) match across loops.

use std::time::Instant;

use libafl::corpus::{Corpus as _, InMemoryCorpus};
use libafl::events::NopEventManager;
use libafl::executors::{Executor, ExitKind, HasObservers};
use libafl::feedback_or_fast;
use libafl::feedbacks::{CrashFeedback, MaxMapFeedback, TimeoutFeedback};
use libafl::fuzzer::{Evaluator, Fuzzer, StdFuzzer};
use libafl::inputs::{BytesInput, HasMutatorBytes};
use libafl::mutators::{HavocScheduledMutator, havoc_mutations};
use libafl::observers::StdMapObserver;
use libafl::schedulers::QueueScheduler;
use libafl::stages::StdMutationalStage;
use libafl::state::{HasCorpus, HasExecutions, HasMaxSize, StdState};
use libafl_bolts::rands::StdRand;
use libafl_bolts::tuples::{RefIndexable, tuple_list, tuple_list_type};
use lyse_proto::hash::sha256;

use crate::EngineError;
use crate::corpus::DiskStore;
use crate::executor::{
    CrashCollector, DriverConfig, Event, MAP_SIZE, Outcome, Target, Virgin, run_sparse,
};
use crate::wire::{CampaignStats, CrashKind, Finding};

type Observers = tuple_list_type!(StdMapObserver<'static, u8, false>);

struct TargetExecutor<'t, T: ?Sized> {
    target: &'t mut T,
    observers: Observers,
    collector: CrashCollector,
    virgin: Virgin,
    pending: Vec<Finding>,
    execs: u64,
    max_execs: u64,
    deadline: Option<Instant>,
}

impl<T: ?Sized> TargetExecutor<'_, T> {
    fn over_budget(&self) -> bool {
        self.execs >= self.max_execs || self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

impl<EM, S, Z, T> Executor<EM, BytesInput, S, Z> for TargetExecutor<'_, T>
where
    S: HasExecutions,
    T: Target + ?Sized,
{
    fn run_target(
        &mut self,
        _fuzzer: &mut Z,
        state: &mut S,
        _mgr: &mut EM,
        input: &BytesInput,
    ) -> Result<ExitKind, libafl::Error> {
        // Past the budget, executions become no-ops so the exec count stays
        // exact even though a stage may still be iterating.
        if self.over_budget() || self.collector.is_full() {
            return Ok(ExitKind::Ok);
        }
        *state.executions_mut() += 1;
        self.execs += 1;
        let bytes = input.mutator_bytes();
        // LibAFL zeroes the observer map in `pre_exec`, so the sparse path
        // applies; the counts stay in the map for the feedbacks to read.
        let map: &mut [u8] = &mut self.observers.0;
        let (outcome, touched) = run_sparse(&mut *self.target, map, bytes);
        let edges = u32::try_from(touched.len()).unwrap_or(u32::MAX);
        self.virgin.merge_sparse(map, &touched);
        if let Some(f) =
            self.collector
                .observe(&mut *self.target, bytes, outcome, edges, self.execs)
        {
            self.pending.push(f);
        }
        Ok(match outcome {
            Outcome::Ok => ExitKind::Ok,
            Outcome::Crash {
                kind: CrashKind::Timeout,
                ..
            } => ExitKind::Timeout,
            Outcome::Crash { .. } => ExitKind::Crash,
        })
    }
}

impl<T: ?Sized> HasObservers for TargetExecutor<'_, T> {
    type Observers = Observers;

    fn observers(&self) -> RefIndexable<&Self::Observers, Self::Observers> {
        RefIndexable::from(&self.observers)
    }

    fn observers_mut(&mut self) -> RefIndexable<&mut Self::Observers, Self::Observers> {
        RefIndexable::from(&mut self.observers)
    }
}

fn loop_err<E>(_: E) -> EngineError {
    EngineError::LoopFailed
}

/// Run a campaign with LibAFL. Same inputs, budgets, events, and findings
/// contract as [`crate::executor::Driver::run`].
pub fn run_libafl<T: Target + ?Sized>(
    target: &mut T,
    cfg: DriverConfig,
    seeds: &[Vec<u8>],
    store: Option<DiskStore>,
    sink: &mut dyn FnMut(Event) -> bool,
) -> Result<CampaignStats, EngineError> {
    let observer = StdMapObserver::owned("edges", vec![0u8; MAP_SIZE]);
    let mut feedback = MaxMapFeedback::new(&observer);
    let mut objective = feedback_or_fast!(CrashFeedback::new(), TimeoutFeedback::new());
    let d = sha256(&cfg.seed);
    let mut seed64 = [0u8; 8];
    seed64.copy_from_slice(&d[..8]);
    let mut state = StdState::new(
        StdRand::with_seed(u64::from_le_bytes(seed64)),
        InMemoryCorpus::<BytesInput>::new(),
        InMemoryCorpus::new(),
        &mut feedback,
        &mut objective,
    )
    .map_err(loop_err)?;
    let max_len = cfg.max_input_len.max(1);
    state.set_max_size(max_len);
    let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), feedback, objective);
    let mut mgr = NopEventManager::new();
    let mut exec = TargetExecutor {
        target,
        observers: tuple_list!(observer),
        collector: CrashCollector::new(cfg.entry_va, cfg.max_findings, store),
        virgin: Virgin::new(MAP_SIZE),
        pending: Vec::new(),
        execs: 0,
        max_execs: cfg.max_execs,
        deadline: cfg.max_time.map(|t| Instant::now() + t),
    };

    let mut stopped = false;
    let mut last_progress = 0u64;
    let mut stats = CampaignStats::default();
    let mut emit = |exec: &mut TargetExecutor<'_, T>,
                    stats: &mut CampaignStats,
                    corpus_size: usize,
                    stopped: &mut bool| {
        for f in exec.pending.drain(..) {
            *stopped |= !sink(Event::Finding(f));
        }
        if cfg.progress_every > 0 && exec.execs / cfg.progress_every > last_progress {
            last_progress = exec.execs / cfg.progress_every;
            fill(stats, exec, corpus_size);
            *stopped |= !sink(Event::Progress(*stats));
        }
    };

    let default_seed = [vec![0u8]];
    let seeds: &[Vec<u8>] = if seeds.is_empty() {
        &default_seed
    } else {
        seeds
    };
    for s in seeds {
        let input = BytesInput::new(s[..s.len().min(max_len)].to_vec());
        fuzzer
            .evaluate_input(&mut state, &mut exec, &mut mgr, &input)
            .map_err(loop_err)?;
        let n = state.corpus().count();
        emit(&mut exec, &mut stats, n, &mut stopped);
    }
    if state.corpus().count() == 0 {
        // Every seed crashed or added no coverage: keep one parent anyway.
        let first = seeds[0][..seeds[0].len().min(max_len)].to_vec();
        fuzzer
            .add_input(&mut state, &mut exec, &mut mgr, BytesInput::new(first))
            .map_err(loop_err)?;
    }

    let mut stages = tuple_list!(StdMutationalStage::new(HavocScheduledMutator::new(
        havoc_mutations()
    )));
    loop {
        if exec.over_budget() {
            stats.budget_exhausted = true;
            break;
        }
        if exec.collector.is_full() || stopped {
            break;
        }
        fuzzer
            .fuzz_one(&mut stages, &mut exec, &mut state, &mut mgr)
            .map_err(loop_err)?;
        let n = state.corpus().count();
        emit(&mut exec, &mut stats, n, &mut stopped);
    }
    let n = state.corpus().count();
    fill(&mut stats, &exec, n);
    Ok(stats)
}

fn fill<T: ?Sized>(stats: &mut CampaignStats, exec: &TargetExecutor<'_, T>, corpus_size: usize) {
    stats.execs = exec.execs;
    stats.edges = exec.virgin.edges();
    stats.corpus_size = u32::try_from(corpus_size).unwrap_or(u32::MAX);
    stats.crashes_total = exec.collector.crashes_total;
    stats.unique_findings = exec.collector.findings();
}
