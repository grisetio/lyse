#![forbid(unsafe_code)]

//! Pure-Rust bounded CDCL SAT solver and bit-vector Tseitin bit-blaster.
//!
//! Features:
//! - Two-watched-literal unit propagation with blocking literals
//! - 1-UIP conflict analysis with learned-clause minimization and LBD scoring
//! - Binary-heap VSIDS variable ordering with phase saving
//! - Luby restarts and periodic learned-clause database reduction
//! - Hard conflict-count and wall-clock deadlines so solving never hangs
//! - Tseitin bit-vector bit-blaster for arithmetic, shifts, comparisons, and 8-bit table lookups

use std::collections::HashMap;
use std::ops::Not;
use std::time::Instant;

/// Boolean literal: variable index in `lit.0 >> 1`, sign bit in `lit.0 & 1` (`1` = negated).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Lit(u32);

impl Lit {
    #[inline]
    pub const fn pos(var: u32) -> Self {
        Self(var << 1)
    }

    #[inline]
    pub const fn neg(var: u32) -> Self {
        Self((var << 1) | 1)
    }

    #[inline]
    pub const fn var(self) -> u32 {
        self.0 >> 1
    }

    #[inline]
    pub const fn is_neg(self) -> bool {
        (self.0 & 1) != 0
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

impl Not for Lit {
    type Output = Self;

    #[inline]
    fn not(self) -> Self {
        Self(self.0 ^ 1)
    }
}

impl std::fmt::Debug for Lit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_neg() {
            write!(f, "-v{}", self.var())
        } else {
            write!(f, "+v{}", self.var())
        }
    }
}

/// Reason a bounded SAT solve stopped before proving SAT or UNSAT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SatStopReason {
    ConflictLimit,
    Timeout,
}

/// Result of a CDCL SAT solve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SatResult {
    Sat(Vec<bool>),
    Unsat,
    Unknown(SatStopReason),
}

/// Resource limits enforced by [`CdclSolver::solve`].
#[derive(Debug, Clone, Copy)]
pub struct SatLimits {
    pub max_conflicts: u64,
    pub deadline: Option<Instant>,
    pub max_learned_clauses: usize,
}

impl Default for SatLimits {
    fn default() -> Self {
        Self {
            max_conflicts: 100_000,
            deadline: None,
            max_learned_clauses: 24_000,
        }
    }
}

#[derive(Clone, Copy)]
struct Watch {
    blocker: Lit,
    clause: u32,
}

struct Clause {
    lits: Vec<Lit>,
    learned: bool,
    lbd: u32,
    activity: f64,
    deleted: bool,
}

const REASON_NONE: u32 = u32::MAX;
const HEAP_ABSENT: usize = usize::MAX;
const VAR_DECAY: f64 = 0.95;
const CLAUSE_DECAY: f64 = 0.999;

/// Bounded CDCL SAT solver.
pub struct CdclSolver {
    num_vars: usize,
    /// `0` = unassigned, `1` = true, `-1` = false.
    assigns: Vec<i8>,
    level: Vec<u32>,
    reason: Vec<u32>,
    phase: Vec<bool>,
    trail: Vec<Lit>,
    trail_lim: Vec<usize>,
    qhead: usize,
    clauses: Vec<Clause>,
    watches: Vec<Vec<Watch>>,
    /// Variable activity scores for VSIDS.
    activity: Vec<f64>,
    var_inc: f64,
    clause_inc: f64,
    /// Binary max-heap of unassigned variables ordered by `activity`.
    heap: Vec<u32>,
    heap_pos: Vec<usize>,
    /// Scratch buffers reused across conflicts.
    seen: Vec<u8>,
    lbd_mark: Vec<u32>,
    lbd_epoch: u32,
    learned_count: usize,
    conflicts: u64,
    unsat: bool,
}

impl Default for CdclSolver {
    fn default() -> Self {
        Self::new()
    }
}

impl CdclSolver {
    pub fn new() -> Self {
        Self {
            num_vars: 0,
            assigns: Vec::new(),
            level: Vec::new(),
            reason: Vec::new(),
            phase: Vec::new(),
            trail: Vec::new(),
            trail_lim: Vec::new(),
            qhead: 0,
            clauses: Vec::new(),
            watches: Vec::new(),
            activity: Vec::new(),
            var_inc: 1.0,
            clause_inc: 1.0,
            heap: Vec::new(),
            heap_pos: Vec::new(),
            seen: Vec::new(),
            lbd_mark: Vec::new(),
            lbd_epoch: 0,
            learned_count: 0,
            conflicts: 0,
            unsat: false,
        }
    }

    pub fn num_vars(&self) -> usize {
        self.num_vars
    }

    pub fn num_clauses(&self) -> usize {
        self.clauses.len()
    }

    pub fn conflicts(&self) -> u64 {
        self.conflicts
    }

    /// Allocate a fresh Boolean variable and return its positive literal.
    pub fn new_var(&mut self) -> Lit {
        let v = self.num_vars as u32;
        self.num_vars += 1;
        self.assigns.push(0);
        self.level.push(0);
        self.reason.push(REASON_NONE);
        self.phase.push(false);
        self.watches.push(Vec::new());
        self.watches.push(Vec::new());
        self.activity.push(0.0);
        self.heap_pos.push(HEAP_ABSENT);
        self.seen.push(0);
        self.lbd_mark.push(0);
        self.heap_insert(v);
        Lit::pos(v)
    }

    #[inline]
    fn lit_value(&self, lit: Lit) -> i8 {
        let a = self.assigns[lit.var() as usize];
        if lit.is_neg() { -a } else { a }
    }

    #[inline]
    fn decision_level(&self) -> u32 {
        self.trail_lim.len() as u32
    }

    /// Add an original clause at decision level 0.
    pub fn add_clause(&mut self, lits: &[Lit]) {
        if self.unsat {
            return;
        }
        debug_assert_eq!(self.decision_level(), 0);

        let mut cleaned = Vec::with_capacity(lits.len());
        for &l in lits {
            let v = self.lit_value(l);
            if v == 1 {
                // Already satisfied at level 0.
                return;
            }
            if v == -1 {
                // Falsified at level 0.
                continue;
            }
            cleaned.push(l);
        }
        cleaned.sort_unstable();
        cleaned.dedup();
        for w in cleaned.windows(2) {
            if w[0] == !w[1] {
                // Tautology (x \/ ~x).
                return;
            }
        }

        match cleaned.len() {
            0 => {
                self.unsat = true;
            }
            1 => {
                let l = cleaned[0];
                if !self.enqueue(l, REASON_NONE) {
                    self.unsat = true;
                }
            }
            _ => {
                let l0 = cleaned[0];
                let l1 = cleaned[1];
                let cid = self.clauses.len() as u32;
                self.clauses.push(Clause {
                    lits: cleaned,
                    learned: false,
                    lbd: 0,
                    activity: 0.0,
                    deleted: false,
                });
                self.watches[l0.index()].push(Watch {
                    blocker: l1,
                    clause: cid,
                });
                self.watches[l1.index()].push(Watch {
                    blocker: l0,
                    clause: cid,
                });
            }
        }
    }

    pub fn add_unit(&mut self, a: Lit) {
        self.add_clause(&[a]);
    }

    pub fn add_binary(&mut self, a: Lit, b: Lit) {
        self.add_clause(&[a, b]);
    }

    pub fn add_ternary(&mut self, a: Lit, b: Lit, c: Lit) {
        self.add_clause(&[a, b, c]);
    }

    #[inline]
    fn enqueue(&mut self, lit: Lit, reason: u32) -> bool {
        let v = self.lit_value(lit);
        if v != 0 {
            return v == 1;
        }
        let var = lit.var() as usize;
        self.assigns[var] = if lit.is_neg() { -1 } else { 1 };
        self.level[var] = self.decision_level();
        self.reason[var] = reason;
        self.trail.push(lit);
        true
    }

    /// Run two-watched-literal Boolean Constraint Propagation (BCP).
    /// Returns `Some(clause_idx)` on conflict, `None` if propagation finishes cleanly.
    fn propagate(&mut self) -> Option<u32> {
        while self.qhead < self.trail.len() {
            let p = self.trail[self.qhead];
            self.qhead += 1;

            // `p` became true, so `false_lit = !p` became false.
            let false_lit = !p;
            let w_idx = false_lit.index();
            let mut watches = std::mem::take(&mut self.watches[w_idx]);

            let mut i = 0usize;
            let mut j = 0usize;
            let mut conflict = None;

            while i < watches.len() {
                let w = watches[i];
                i += 1;

                if self.clauses[w.clause as usize].deleted {
                    continue;
                }
                if self.lit_value(w.blocker) == 1 {
                    watches[j] = w;
                    j += 1;
                    continue;
                }

                let cid = w.clause as usize;
                // Ensure `false_lit` is in `lits[1]`.
                if self.clauses[cid].lits[0] == false_lit {
                    self.clauses[cid].lits.swap(0, 1);
                }

                let first = self.clauses[cid].lits[0];
                let first_val = self.lit_value(first);
                if first_val == 1 {
                    watches[j] = Watch {
                        blocker: first,
                        clause: w.clause,
                    };
                    j += 1;
                    continue;
                }

                // Look for a replacement watched literal in `lits[2..]`.
                let mut found_replacement = None;
                for k in 2..self.clauses[cid].lits.len() {
                    let cand = self.clauses[cid].lits[k];
                    if self.lit_value(cand) != -1 {
                        found_replacement = Some((k, cand));
                        break;
                    }
                }

                if let Some((k, cand)) = found_replacement {
                    self.clauses[cid].lits.swap(1, k);
                    self.watches[cand.index()].push(Watch {
                        blocker: first,
                        clause: w.clause,
                    });
                    continue;
                }

                // No replacement watch: clause is unit or conflicting.
                watches[j] = Watch {
                    blocker: first,
                    clause: w.clause,
                };
                j += 1;

                if first_val == -1 {
                    conflict = Some(w.clause);
                    // Copy remaining watches untouched.
                    while i < watches.len() {
                        watches[j] = watches[i];
                        i += 1;
                        j += 1;
                    }
                    self.qhead = self.trail.len();
                    break;
                } else {
                    let ok = self.enqueue(first, w.clause);
                    debug_assert!(ok);
                }
            }

            watches.truncate(j);
            // Preserve any new watches appended to `self.watches[w_idx]` (shouldn't happen for
            // `false_lit`, but extend defensively).
            if !self.watches[w_idx].is_empty() {
                watches.extend_from_slice(&self.watches[w_idx]);
            }
            self.watches[w_idx] = watches;

            if conflict.is_some() {
                return conflict;
            }
        }
        None
    }

    fn backtrack(&mut self, target_level: u32) {
        let target_usize = target_level as usize;
        if self.trail_lim.len() <= target_usize {
            return;
        }
        let lim = self.trail_lim[target_usize];
        while self.trail.len() > lim {
            let lit = self.trail.pop().unwrap();
            let var = lit.var() as usize;
            self.phase[var] = !lit.is_neg();
            self.assigns[var] = 0;
            self.reason[var] = REASON_NONE;
            self.heap_insert(lit.var());
        }
        self.trail_lim.truncate(target_usize);
        self.qhead = self.trail.len();
    }

    /// 1-UIP conflict analysis with recursive learned-clause minimization.
    /// Returns `(learned_clause, backtrack_level, lbd)`.
    fn analyze(&mut self, mut confl: u32) -> (Vec<Lit>, u32, u32) {
        let cur_level = self.decision_level();
        let mut learnt = vec![Lit::pos(0)]; // placeholder at index 0 for asserting literal
        let mut path_c = 0usize;
        let mut p_opt: Option<Lit> = None;
        let mut trail_idx = self.trail.len();
        let mut to_clear: Vec<usize> = Vec::new();

        loop {
            let cid = confl as usize;
            if self.clauses[cid].learned {
                self.bump_clause_activity(cid);
            }

            let start = usize::from(p_opt.is_some());
            let cl_len = self.clauses[cid].lits.len();
            for i in start..cl_len {
                let q = self.clauses[cid].lits[i];
                let qv = q.var() as usize;
                let lvl = self.level[qv];
                if self.seen[qv] == 0 && lvl > 0 {
                    self.bump_var_activity(q.var());
                    self.seen[qv] = 1;
                    to_clear.push(qv);
                    if lvl >= cur_level {
                        path_c += 1;
                    } else {
                        learnt.push(q);
                    }
                }
            }

            // Pick the next most recently assigned literal on the trail marked `seen`.
            let next_p = loop {
                trail_idx -= 1;
                let lit = self.trail[trail_idx];
                if self.seen[lit.var() as usize] != 0 {
                    break lit;
                }
            };
            p_opt = Some(next_p);
            let pv = next_p.var() as usize;
            self.seen[pv] = 0;
            path_c -= 1;
            if path_c == 0 {
                learnt[0] = !next_p;
                break;
            }
            confl = self.reason[pv];
            debug_assert_ne!(confl, REASON_NONE);
        }

        // Local clause minimization: drop literals whose reason antecedents are all seen/level 0.
        let mut keep = 1usize;
        for i in 1..learnt.len() {
            let l = learnt[i];
            let r = self.reason[l.var() as usize];
            if r == REASON_NONE {
                learnt[keep] = l;
                keep += 1;
            } else {
                let c = &self.clauses[r as usize];
                let redundant = c.lits[1..].iter().all(|&ant| {
                    let av = ant.var() as usize;
                    self.level[av] == 0 || self.seen[av] != 0
                });
                if !redundant {
                    learnt[keep] = l;
                    keep += 1;
                }
            }
        }
        learnt.truncate(keep);

        for v in to_clear {
            self.seen[v] = 0;
        }

        // Compute backtrack level and place a literal from that level at index 1.
        let bt_level = if learnt.len() == 1 {
            0
        } else {
            let mut max_i = 1usize;
            let mut max_lvl = self.level[learnt[1].var() as usize];
            for (i, &l) in learnt.iter().enumerate().skip(2) {
                let lv = self.level[l.var() as usize];
                if lv > max_lvl {
                    max_lvl = lv;
                    max_i = i;
                }
            }
            learnt.swap(1, max_i);
            max_lvl
        };

        // Compute LBD (number of distinct decision levels in learned clause).
        self.lbd_epoch = self.lbd_epoch.wrapping_add(1);
        if self.lbd_epoch == 0 {
            self.lbd_mark.fill(0);
            self.lbd_epoch = 1;
        }
        let epoch = self.lbd_epoch;
        let mut lbd = 0u32;
        for &l in &learnt {
            let lv = self.level[l.var() as usize] as usize;
            if lv < self.lbd_mark.len() && self.lbd_mark[lv] != epoch {
                self.lbd_mark[lv] = epoch;
                lbd += 1;
            }
        }

        (learnt, bt_level, lbd)
    }

    fn reduce_db(&mut self, max_learned: usize) {
        let mut deletable: Vec<(u32, u32, f64)> = Vec::new();
        for (cid, cl) in self.clauses.iter().enumerate() {
            if !cl.learned || cl.deleted || cl.lbd <= 2 {
                continue;
            }
            // Do not delete a clause that is currently the reason for an assigned literal.
            let l0_var = cl.lits[0].var() as usize;
            if self.assigns[l0_var] != 0 && self.reason[l0_var] == cid as u32 {
                continue;
            }
            deletable.push((cid as u32, cl.lbd, cl.activity));
        }
        if deletable.len() <= max_learned / 2 {
            return;
        }
        // Sort worst clauses first (higher LBD, lower activity).
        deletable.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal))
        });
        let to_remove = deletable.len() / 2;
        for &(cid, _, _) in &deletable[..to_remove] {
            self.clauses[cid as usize].deleted = true;
            self.clauses[cid as usize].lits.clear();
            self.clauses[cid as usize].lits.shrink_to_fit();
            self.learned_count = self.learned_count.saturating_sub(1);
        }
        // Compact watch lists.
        for ws in &mut self.watches {
            ws.retain(|w| !self.clauses[w.clause as usize].deleted);
        }
    }

    #[inline]
    fn bump_var_activity(&mut self, var: u32) {
        let v = var as usize;
        self.activity[v] += self.var_inc;
        if self.activity[v] > 1e100 {
            for a in &mut self.activity {
                *a *= 1e-100;
            }
            self.var_inc *= 1e-100;
        }
        if self.heap_pos[v] != HEAP_ABSENT {
            self.heap_sift_up(self.heap_pos[v]);
        }
    }

    #[inline]
    fn decay_var_activity(&mut self) {
        self.var_inc /= VAR_DECAY;
    }

    #[inline]
    fn bump_clause_activity(&mut self, cid: usize) {
        self.clauses[cid].activity += self.clause_inc;
        if self.clauses[cid].activity > 1e20 {
            for cl in &mut self.clauses {
                if cl.learned {
                    cl.activity *= 1e-20;
                }
            }
            self.clause_inc *= 1e-20;
        }
    }

    #[inline]
    fn decay_clause_activity(&mut self) {
        self.clause_inc /= CLAUSE_DECAY;
    }

    fn heap_insert(&mut self, var: u32) {
        let v = var as usize;
        if self.heap_pos[v] != HEAP_ABSENT {
            return;
        }
        let idx = self.heap.len();
        self.heap.push(var);
        self.heap_pos[v] = idx;
        self.heap_sift_up(idx);
    }

    fn heap_pop(&mut self) -> Option<u32> {
        let top = *self.heap.first()?;
        let last = self.heap.pop().unwrap();
        self.heap_pos[top as usize] = HEAP_ABSENT;
        if !self.heap.is_empty() {
            self.heap[0] = last;
            self.heap_pos[last as usize] = 0;
            self.heap_sift_down(0);
        }
        Some(top)
    }

    fn heap_sift_up(&mut self, mut idx: usize) {
        let var = self.heap[idx];
        let act = self.activity[var as usize];
        while idx > 0 {
            let parent = (idx - 1) >> 1;
            let pvar = self.heap[parent];
            if act <= self.activity[pvar as usize] {
                break;
            }
            self.heap[idx] = pvar;
            self.heap_pos[pvar as usize] = idx;
            idx = parent;
        }
        self.heap[idx] = var;
        self.heap_pos[var as usize] = idx;
    }

    fn heap_sift_down(&mut self, mut idx: usize) {
        let var = self.heap[idx];
        let act = self.activity[var as usize];
        let len = self.heap.len();
        loop {
            let left = (idx << 1) + 1;
            if left >= len {
                break;
            }
            let right = left + 1;
            let best = if right < len
                && self.activity[self.heap[right] as usize]
                    > self.activity[self.heap[left] as usize]
            {
                right
            } else {
                left
            };
            let bvar = self.heap[best];
            if self.activity[bvar as usize] <= act {
                break;
            }
            self.heap[idx] = bvar;
            self.heap_pos[bvar as usize] = idx;
            idx = best;
        }
        self.heap[idx] = var;
        self.heap_pos[var as usize] = idx;
    }

    fn pick_branch_lit(&mut self) -> Option<Lit> {
        while let Some(var) = self.heap_pop() {
            if self.assigns[var as usize] == 0 {
                return Some(if self.phase[var as usize] {
                    Lit::pos(var)
                } else {
                    Lit::neg(var)
                });
            }
        }
        None
    }

    /// Solve the CNF instance under strict conflict and wall-clock limits.
    pub fn solve(&mut self, limits: SatLimits) -> SatResult {
        if self.unsat {
            return SatResult::Unsat;
        }
        if let Some(dl) = limits.deadline
            && Instant::now() >= dl
        {
            self.backtrack(0);
            return SatResult::Unknown(SatStopReason::Timeout);
        }

        // Initial level-0 propagation.
        if self.propagate().is_some() {
            self.unsat = true;
            return SatResult::Unsat;
        }

        let mut restart_idx = 0u32;
        let restart_base = 100u64;
        let mut conflicts_until_restart = restart_base * luby(restart_idx);
        let max_learned = limits.max_learned_clauses.max(1024);

        loop {
            if let Some(confl) = self.propagate() {
                self.conflicts += 1;
                if self.decision_level() == 0 {
                    self.unsat = true;
                    return SatResult::Unsat;
                }
                if self.conflicts >= limits.max_conflicts {
                    self.backtrack(0);
                    return SatResult::Unknown(SatStopReason::ConflictLimit);
                }
                if self.conflicts.is_multiple_of(64)
                    && let Some(dl) = limits.deadline
                    && Instant::now() >= dl
                {
                    self.backtrack(0);
                    return SatResult::Unknown(SatStopReason::Timeout);
                }

                let (learnt, bt_level, lbd) = self.analyze(confl);
                self.backtrack(bt_level);

                if learnt.len() == 1 {
                    let ok = self.enqueue(learnt[0], REASON_NONE);
                    if !ok {
                        self.unsat = true;
                        return SatResult::Unsat;
                    }
                } else {
                    let l0 = learnt[0];
                    let l1 = learnt[1];
                    let cid = self.clauses.len() as u32;
                    self.clauses.push(Clause {
                        lits: learnt,
                        learned: true,
                        lbd,
                        activity: self.clause_inc,
                        deleted: false,
                    });
                    self.watches[l0.index()].push(Watch {
                        blocker: l1,
                        clause: cid,
                    });
                    self.watches[l1.index()].push(Watch {
                        blocker: l0,
                        clause: cid,
                    });
                    self.learned_count += 1;
                    let ok = self.enqueue(l0, cid);
                    debug_assert!(ok);
                }

                self.decay_var_activity();
                self.decay_clause_activity();

                conflicts_until_restart = conflicts_until_restart.saturating_sub(1);
                if conflicts_until_restart == 0 {
                    self.backtrack(0);
                    restart_idx = restart_idx.saturating_add(1);
                    conflicts_until_restart = restart_base.saturating_mul(luby(restart_idx));
                }

                if self.learned_count > max_learned {
                    self.reduce_db(max_learned);
                }
            } else {
                // No conflict: pick next decision variable.
                match self.pick_branch_lit() {
                    Some(lit) => {
                        self.trail_lim.push(self.trail.len());
                        let ok = self.enqueue(lit, REASON_NONE);
                        debug_assert!(ok);
                    }
                    None => {
                        let model = self.assigns.iter().map(|&a| a == 1).collect();
                        self.backtrack(0);
                        return SatResult::Sat(model);
                    }
                }
            }
        }
    }
}

/// Standard Luby restart sequence (1, 1, 2, 1, 1, 2, 4, 1, ...), 0-indexed.
fn luby(i: u32) -> u64 {
    let mut x = u64::from(i) + 1;
    let mut k = 1u32;
    while (1u64 << k) - 1 < x {
        k += 1;
    }
    loop {
        let pow2_k = 1u64 << k;
        if x == pow2_k - 1 {
            return 1u64 << (k - 1);
        }
        x -= (1u64 << (k - 1)) - 1;
        while k > 1 && (1u64 << (k - 1)) > x {
            k -= 1;
        }
    }
}

// ---------------------------------------------------------------------------
// Tseitin Bit-Vector Bit-Blaster
// ---------------------------------------------------------------------------

/// Tseitin bit-vector encoder backed by [`CdclSolver`].
///
/// Bit-vectors are represented as `Vec<Lit>` in LSB-first order (`bv[0]` is bit 0).
pub struct BitBlaster {
    solver: CdclSolver,
    const_true: Lit,
    const_false: Lit,
    /// Structural sharing cache for mux gates `(sel, hi, lo)` to keep table-lookup trees compact.
    ite_cache: HashMap<(Lit, Lit, Lit), Lit>,
}

impl Default for BitBlaster {
    fn default() -> Self {
        Self::new()
    }
}

impl BitBlaster {
    pub fn new() -> Self {
        let mut solver = CdclSolver::new();
        let const_true = solver.new_var();
        solver.add_unit(const_true);
        Self {
            solver,
            const_true,
            const_false: !const_true,
            ite_cache: HashMap::new(),
        }
    }

    pub fn solver(&self) -> &CdclSolver {
        &self.solver
    }

    #[inline]
    pub const fn lit_true(&self) -> Lit {
        self.const_true
    }

    #[inline]
    pub const fn lit_false(&self) -> Lit {
        self.const_false
    }

    pub fn fresh_lit(&mut self) -> Lit {
        self.solver.new_var()
    }

    pub fn fresh_bv(&mut self, width: usize) -> Vec<Lit> {
        (0..width).map(|_| self.solver.new_var()).collect()
    }

    pub fn const_bv(&self, val: u128, width: usize) -> Vec<Lit> {
        (0..width)
            .map(|i| {
                if ((val >> i) & 1) != 0 {
                    self.const_true
                } else {
                    self.const_false
                }
            })
            .collect()
    }

    pub fn assert_true(&mut self, a: Lit) {
        self.solver.add_unit(a);
    }

    pub fn assert_false(&mut self, a: Lit) {
        self.solver.add_unit(!a);
    }

    pub fn assert_eq_lit(&mut self, a: Lit, b: Lit) {
        if a == b {
            return;
        }
        if a == !b {
            self.solver.add_clause(&[]);
            return;
        }
        if a == self.const_true {
            self.assert_true(b);
            return;
        }
        if a == self.const_false {
            self.assert_false(b);
            return;
        }
        if b == self.const_true {
            self.assert_true(a);
            return;
        }
        if b == self.const_false {
            self.assert_false(a);
            return;
        }
        self.solver.add_binary(!a, b);
        self.solver.add_binary(a, !b);
    }

    pub fn and_lit(&mut self, a: Lit, b: Lit) -> Lit {
        if a == self.const_false || b == self.const_false || a == !b {
            return self.const_false;
        }
        if a == self.const_true {
            return b;
        }
        if b == self.const_true || a == b {
            return a;
        }
        let z = self.solver.new_var();
        self.solver.add_binary(!z, a);
        self.solver.add_binary(!z, b);
        self.solver.add_ternary(!a, !b, z);
        z
    }

    pub fn or_lit(&mut self, a: Lit, b: Lit) -> Lit {
        !self.and_lit(!a, !b)
    }

    pub fn xor_lit(&mut self, a: Lit, b: Lit) -> Lit {
        if a == self.const_false {
            return b;
        }
        if b == self.const_false {
            return a;
        }
        if a == self.const_true {
            return !b;
        }
        if b == self.const_true {
            return !a;
        }
        if a == b {
            return self.const_false;
        }
        if a == !b {
            return self.const_true;
        }
        let z = self.solver.new_var();
        self.solver.add_ternary(!a, !b, !z);
        self.solver.add_ternary(a, b, !z);
        self.solver.add_ternary(!a, b, z);
        self.solver.add_ternary(a, !b, z);
        z
    }

    pub fn iff_lit(&mut self, a: Lit, b: Lit) -> Lit {
        !self.xor_lit(a, b)
    }

    /// `if cond { t } else { e }` with constant folding and cache deduplication.
    pub fn ite_lit(&mut self, cond: Lit, t: Lit, e: Lit) -> Lit {
        if cond == self.const_true {
            return t;
        }
        if cond == self.const_false {
            return e;
        }
        if t == e {
            return t;
        }
        if t == self.const_true && e == self.const_false {
            return cond;
        }
        if t == self.const_false && e == self.const_true {
            return !cond;
        }
        if t == self.const_true {
            return self.or_lit(cond, e);
        }
        if t == self.const_false {
            return self.and_lit(!cond, e);
        }
        if e == self.const_true {
            return self.or_lit(!cond, t);
        }
        if e == self.const_false {
            return self.and_lit(cond, t);
        }
        if t == !e {
            return self.xor_lit(!cond, t);
        }
        if let Some(&cached) = self.ite_cache.get(&(cond, t, e)) {
            return cached;
        }
        let z = self.solver.new_var();
        // cond => (z <-> t)
        self.solver.add_ternary(!cond, !t, z);
        self.solver.add_ternary(!cond, t, !z);
        // !cond => (z <-> e)
        self.solver.add_ternary(cond, !e, z);
        self.solver.add_ternary(cond, e, !z);
        self.ite_cache.insert((cond, t, e), z);
        z
    }

    pub fn bv_not(&self, a: &[Lit]) -> Vec<Lit> {
        a.iter().map(|&l| !l).collect()
    }

    pub fn bv_and(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        debug_assert_eq!(a.len(), b.len());
        a.iter()
            .zip(b.iter())
            .map(|(&x, &y)| self.and_lit(x, y))
            .collect()
    }

    pub fn bv_or(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        debug_assert_eq!(a.len(), b.len());
        a.iter()
            .zip(b.iter())
            .map(|(&x, &y)| self.or_lit(x, y))
            .collect()
    }

    pub fn bv_xor(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        debug_assert_eq!(a.len(), b.len());
        a.iter()
            .zip(b.iter())
            .map(|(&x, &y)| self.xor_lit(x, y))
            .collect()
    }

    pub fn bv_ite(&mut self, cond: Lit, t: &[Lit], e: &[Lit]) -> Vec<Lit> {
        debug_assert_eq!(t.len(), e.len());
        t.iter()
            .zip(e.iter())
            .map(|(&x, &y)| self.ite_lit(cond, x, y))
            .collect()
    }

    pub fn bv_zext(&self, a: &[Lit], new_width: usize) -> Vec<Lit> {
        let mut out = Vec::with_capacity(new_width);
        let take = a.len().min(new_width);
        out.extend_from_slice(&a[..take]);
        while out.len() < new_width {
            out.push(self.const_false);
        }
        out
    }

    pub fn bv_sext(&self, a: &[Lit], new_width: usize) -> Vec<Lit> {
        let mut out = Vec::with_capacity(new_width);
        let take = a.len().min(new_width);
        out.extend_from_slice(&a[..take]);
        let sign = a.last().copied().unwrap_or(self.const_false);
        while out.len() < new_width {
            out.push(sign);
        }
        out
    }

    /// Ripple-carry adder returning `(sum, carry_out)`.
    pub fn bv_add_with_carry(&mut self, a: &[Lit], b: &[Lit], mut carry: Lit) -> (Vec<Lit>, Lit) {
        debug_assert_eq!(a.len(), b.len());
        let mut sum = Vec::with_capacity(a.len());
        for (&x, &y) in a.iter().zip(b.iter()) {
            let x_xor_y = self.xor_lit(x, y);
            let s = self.xor_lit(x_xor_y, carry);
            let c1 = self.and_lit(x, y);
            let c2 = self.and_lit(carry, x_xor_y);
            carry = self.or_lit(c1, c2);
            sum.push(s);
        }
        (sum, carry)
    }

    pub fn bv_add(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        self.bv_add_with_carry(a, b, self.const_false).0
    }

    pub fn bv_sub(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        let nb = self.bv_not(b);
        self.bv_add_with_carry(a, &nb, self.const_true).0
    }

    pub fn bv_neg(&mut self, a: &[Lit]) -> Vec<Lit> {
        let zero = self.const_bv(0, a.len());
        self.bv_sub(&zero, a)
    }

    /// Truncating shift-and-add multiplier (`w x w -> w` bits).
    pub fn bv_mul(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        debug_assert_eq!(a.len(), b.len());
        let w = a.len();
        let mut acc = self.const_bv(0, w);
        for (i, &bi) in b.iter().enumerate() {
            if bi == self.const_false {
                continue;
            }
            let mut partial = Vec::with_capacity(w);
            for _ in 0..i {
                partial.push(self.const_false);
            }
            for &aj in &a[..(w - i)] {
                partial.push(self.and_lit(aj, bi));
            }
            acc = self.bv_add(&acc, &partial);
        }
        acc
    }

    pub fn bv_shl_const(&self, a: &[Lit], shift: usize) -> Vec<Lit> {
        let w = a.len();
        if shift >= w {
            return self.const_bv(0, w);
        }
        let mut out = vec![self.const_false; w];
        out[shift..w].copy_from_slice(&a[..(w - shift)]);
        out
    }

    pub fn bv_lshr_const(&self, a: &[Lit], shift: usize) -> Vec<Lit> {
        let w = a.len();
        if shift >= w {
            return self.const_bv(0, w);
        }
        let mut out = vec![self.const_false; w];
        out[..(w - shift)].copy_from_slice(&a[shift..w]);
        out
    }

    pub fn bv_ashr_const(&self, a: &[Lit], shift: usize) -> Vec<Lit> {
        let w = a.len();
        if w == 0 {
            return Vec::new();
        }
        let sign = a[w - 1];
        if shift >= w {
            return vec![sign; w];
        }
        let mut out = vec![sign; w];
        out[..(w - shift)].copy_from_slice(&a[shift..w]);
        out
    }

    pub fn bv_rotl_const(&self, a: &[Lit], shift: usize) -> Vec<Lit> {
        let w = a.len();
        if w == 0 {
            return Vec::new();
        }
        let s = shift % w;
        if s == 0 {
            return a.to_vec();
        }
        let mut out = Vec::with_capacity(w);
        out.extend_from_slice(&a[(w - s)..w]);
        out.extend_from_slice(&a[..(w - s)]);
        out
    }

    pub fn bv_rotr_const(&self, a: &[Lit], shift: usize) -> Vec<Lit> {
        let w = a.len();
        if w == 0 {
            return Vec::new();
        }
        let s = shift % w;
        if s == 0 {
            return a.to_vec();
        }
        let mut out = Vec::with_capacity(w);
        out.extend_from_slice(&a[s..w]);
        out.extend_from_slice(&a[..s]);
        out
    }

    /// Symbolic barrel left shift (zeros when `shift >= width`).
    pub fn bv_shl(&mut self, a: &[Lit], shift: &[Lit]) -> Vec<Lit> {
        let w = a.len();
        if w == 0 {
            return Vec::new();
        }
        let mut cur = a.to_vec();
        let mut overflow = self.const_false;
        for (bit_idx, &sbit) in shift.iter().enumerate() {
            let amt = 1usize.checked_shl(bit_idx as u32).unwrap_or(usize::MAX);
            if amt >= w {
                overflow = self.or_lit(overflow, sbit);
            } else if sbit != self.const_false {
                let shifted = self.bv_shl_const(&cur, amt);
                cur = self.bv_ite(sbit, &shifted, &cur);
            }
        }
        if overflow != self.const_false {
            let zero = self.const_bv(0, w);
            cur = self.bv_ite(overflow, &zero, &cur);
        }
        cur
    }

    /// Symbolic barrel logical right shift (zeros when `shift >= width`).
    pub fn bv_lshr(&mut self, a: &[Lit], shift: &[Lit]) -> Vec<Lit> {
        let w = a.len();
        if w == 0 {
            return Vec::new();
        }
        let mut cur = a.to_vec();
        let mut overflow = self.const_false;
        for (bit_idx, &sbit) in shift.iter().enumerate() {
            let amt = 1usize.checked_shl(bit_idx as u32).unwrap_or(usize::MAX);
            if amt >= w {
                overflow = self.or_lit(overflow, sbit);
            } else if sbit != self.const_false {
                let shifted = self.bv_lshr_const(&cur, amt);
                cur = self.bv_ite(sbit, &shifted, &cur);
            }
        }
        if overflow != self.const_false {
            let zero = self.const_bv(0, w);
            cur = self.bv_ite(overflow, &zero, &cur);
        }
        cur
    }

    /// Symbolic barrel arithmetic right shift (clamps to sign bit when `shift >= width`).
    pub fn bv_ashr(&mut self, a: &[Lit], shift: &[Lit]) -> Vec<Lit> {
        let w = a.len();
        if w == 0 {
            return Vec::new();
        }
        let sign = a[w - 1];
        let mut cur = a.to_vec();
        let mut overflow = self.const_false;
        for (bit_idx, &sbit) in shift.iter().enumerate() {
            let amt = 1usize.checked_shl(bit_idx as u32).unwrap_or(usize::MAX);
            if amt >= w {
                overflow = self.or_lit(overflow, sbit);
            } else if sbit != self.const_false {
                let shifted = self.bv_ashr_const(&cur, amt);
                cur = self.bv_ite(sbit, &shifted, &cur);
            }
        }
        if overflow != self.const_false {
            let fill = vec![sign; w];
            cur = self.bv_ite(overflow, &fill, &cur);
        }
        cur
    }

    pub fn bv_eq(&mut self, a: &[Lit], b: &[Lit]) -> Lit {
        debug_assert_eq!(a.len(), b.len());
        let mut acc = self.const_true;
        for (&x, &y) in a.iter().zip(b.iter()) {
            let eq = self.iff_lit(x, y);
            acc = self.and_lit(acc, eq);
        }
        acc
    }

    pub fn bv_assert_eq(&mut self, a: &[Lit], b: &[Lit]) {
        debug_assert_eq!(a.len(), b.len());
        for (&x, &y) in a.iter().zip(b.iter()) {
            self.assert_eq_lit(x, y);
        }
    }

    /// Unsigned less-than (`a < b`): borrow out of `a - b` (`!carry_out(a + ~b + 1)`).
    pub fn bv_ult(&mut self, a: &[Lit], b: &[Lit]) -> Lit {
        debug_assert_eq!(a.len(), b.len());
        let nb = self.bv_not(b);
        let (_, cout) = self.bv_add_with_carry(a, &nb, self.const_true);
        !cout
    }

    pub fn bv_ule(&mut self, a: &[Lit], b: &[Lit]) -> Lit {
        !self.bv_ult(b, a)
    }

    /// Signed less-than (`a <_s b`): flip MSB of both operands, then unsigned less-than.
    pub fn bv_slt(&mut self, a: &[Lit], b: &[Lit]) -> Lit {
        debug_assert_eq!(a.len(), b.len());
        if a.is_empty() {
            return self.const_false;
        }
        let mut fa = a.to_vec();
        let mut fb = b.to_vec();
        let last = fa.len() - 1;
        fa[last] = !fa[last];
        fb[last] = !fb[last];
        self.bv_ult(&fa, &fb)
    }

    pub fn bv_sle(&mut self, a: &[Lit], b: &[Lit]) -> Lit {
        !self.bv_slt(b, a)
    }

    /// Concrete 256-entry byte table lookup `table[idx]` via a shared binary mux tree.
    pub fn bv_table_lookup_8(&mut self, table: &[u8; 256], idx: &[Lit]) -> Vec<Lit> {
        debug_assert_eq!(idx.len(), 8);
        let mut out = Vec::with_capacity(8);
        for out_bit in 0..8 {
            let mut layer: Vec<Lit> = (0..256)
                .map(|entry| {
                    if ((table[entry] >> out_bit) & 1) != 0 {
                        self.const_true
                    } else {
                        self.const_false
                    }
                })
                .collect();
            for &sel in idx.iter().take(8) {
                let mut next = Vec::with_capacity(layer.len() / 2);
                for pair in layer.as_chunks::<2>().0 {
                    // pair[0] when sel == 0, pair[1] when sel == 1.
                    next.push(self.ite_lit(sel, pair[1], pair[0]));
                }
                layer = next;
            }
            out.push(layer[0]);
        }
        out
    }

    pub fn solve(&mut self, limits: SatLimits) -> SatResult {
        self.solver.solve(limits)
    }

    pub fn eval_lit(model: &[bool], lit: Lit) -> bool {
        let v = model[lit.var() as usize];
        if lit.is_neg() { !v } else { v }
    }

    pub fn eval_bv(model: &[bool], bv: &[Lit]) -> u128 {
        let mut out = 0u128;
        for (i, &lit) in bv.iter().enumerate().take(128) {
            if Self::eval_lit(model, lit) {
                out |= 1u128 << i;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn cdcl_solves_sat_and_unsat_3sat() {
        // Satisfiable 3-SAT instance.
        let mut s = CdclSolver::new();
        let a = s.new_var();
        let b = s.new_var();
        let c = s.new_var();
        let d = s.new_var();
        s.add_clause(&[a, b, c]);
        s.add_clause(&[!a, b, !d]);
        s.add_clause(&[a, !b, d]);
        s.add_clause(&[!b, !c, d]);
        s.add_clause(&[c, !d]);
        match s.solve(SatLimits::default()) {
            SatResult::Sat(m) => {
                let va = BitBlaster::eval_lit(&m, a);
                let vb = BitBlaster::eval_lit(&m, b);
                let vc = BitBlaster::eval_lit(&m, c);
                let vd = BitBlaster::eval_lit(&m, d);
                assert!(va || vb || vc);
                assert!(!va || vb || !vd);
                assert!(va || !vb || vd);
                assert!(!vb || !vc || vd);
                assert!(vc || !vd);
            }
            other => panic!("expected SAT, got {other:?}"),
        }

        // Unsatisfiable complete 3-var cube (all 8 clauses).
        let mut u = CdclSolver::new();
        let x = u.new_var();
        let y = u.new_var();
        let z = u.new_var();
        for mask in 0u8..8 {
            let l0 = if (mask & 1) != 0 { !x } else { x };
            let l1 = if (mask & 2) != 0 { !y } else { y };
            let l2 = if (mask & 4) != 0 { !z } else { z };
            u.add_clause(&[l0, l1, l2]);
        }
        assert_eq!(u.solve(SatLimits::default()), SatResult::Unsat);
    }

    #[test]
    fn cdcl_proves_pigeonhole_unsat() {
        // PHP(n+1, n): 5 pigeons into 4 holes -> UNSAT.
        let pigeons = 5usize;
        let holes = 4usize;
        let mut s = CdclSolver::new();
        let mut p = vec![vec![Lit::pos(0); holes]; pigeons];
        for row in &mut p {
            for cell in row.iter_mut() {
                *cell = s.new_var();
            }
        }
        // Every pigeon sits in at least one hole.
        for row in &p {
            s.add_clause(row);
        }
        // No hole holds two pigeons.
        for h in 0..holes {
            for (i, pi) in p.iter().enumerate() {
                for pj in &p[(i + 1)..] {
                    s.add_binary(!pi[h], !pj[h]);
                }
            }
        }
        assert_eq!(s.solve(SatLimits::default()), SatResult::Unsat);
    }

    #[test]
    fn bitblaster_inverts_32bit_arx_round() {
        // Invert a coupled 2-word (64-bit) 2-round ARX step:
        //   r0: a = rotl32(a + b, 7) ^ k0; b = rotl32(b + a, 11) ^ k1;
        //   r1: a = rotl32(a + b, 13) ^ k2; b = rotl32(b + a, 17) ^ k3;
        let k = [
            0x1357_9bdfu32,
            0x2468_ace0u32,
            0xdead_beefu32,
            0xcafe_babeu32,
        ];
        let secret_a = 0x4142_4344u32;
        let secret_b = 0x5566_7788u32;

        let mut ta = secret_a;
        let mut tb = secret_b;
        ta = ta.wrapping_add(tb).rotate_left(7) ^ k[0];
        tb = tb.wrapping_add(ta).rotate_left(11) ^ k[1];
        ta = ta.wrapping_add(tb).rotate_left(13) ^ k[2];
        tb = tb.wrapping_add(ta).rotate_left(17) ^ k[3];

        let mut bb = BitBlaster::new();
        let a_in = bb.fresh_bv(32);
        let b_in = bb.fresh_bv(32);

        let k0 = bb.const_bv(u128::from(k[0]), 32);
        let k1 = bb.const_bv(u128::from(k[1]), 32);
        let k2 = bb.const_bv(u128::from(k[2]), 32);
        let k3 = bb.const_bv(u128::from(k[3]), 32);

        let s0 = bb.bv_add(&a_in, &b_in);
        let r0 = bb.bv_rotl_const(&s0, 7);
        let a1 = bb.bv_xor(&r0, &k0);

        let s1 = bb.bv_add(&b_in, &a1);
        let r1 = bb.bv_rotl_const(&s1, 11);
        let b1 = bb.bv_xor(&r1, &k1);

        let s2 = bb.bv_add(&a1, &b1);
        let r2 = bb.bv_rotl_const(&s2, 13);
        let a2 = bb.bv_xor(&r2, &k2);

        let s3 = bb.bv_add(&b1, &a2);
        let r3 = bb.bv_rotl_const(&s3, 17);
        let b2 = bb.bv_xor(&r3, &k3);

        let tgt_a = bb.const_bv(u128::from(ta), 32);
        let tgt_b = bb.const_bv(u128::from(tb), 32);
        bb.bv_assert_eq(&a2, &tgt_a);
        bb.bv_assert_eq(&b2, &tgt_b);

        match bb.solve(SatLimits {
            max_conflicts: 50_000,
            deadline: Some(Instant::now() + Duration::from_secs(5)),
            ..SatLimits::default()
        }) {
            SatResult::Sat(model) => {
                assert_eq!(BitBlaster::eval_bv(&model, &a_in) as u32, secret_a);
                assert_eq!(BitBlaster::eval_bv(&model, &b_in) as u32, secret_b);
            }
            other => panic!("expected SAT for 2-round ARX, got {other:?}"),
        }
    }

    #[test]
    fn bitblaster_inverts_table_lookup() {
        let mut sbox = [0u8; 256];
        for (i, slot) in sbox.iter_mut().enumerate() {
            *slot = ((i as u8).wrapping_mul(37)).wrapping_add(19) ^ 0x5a;
        }
        let target_in = 0x7cu8;
        let target_out = sbox[target_in as usize];

        let mut bb = BitBlaster::new();
        let x = bb.fresh_bv(8);
        let y = bb.bv_table_lookup_8(&sbox, &x);
        let tgt = bb.const_bv(u128::from(target_out), 8);
        bb.bv_assert_eq(&y, &tgt);

        match bb.solve(SatLimits::default()) {
            SatResult::Sat(model) => {
                assert_eq!(BitBlaster::eval_bv(&model, &x) as u8, target_in);
            }
            other => panic!("expected SAT for S-box lookup, got {other:?}"),
        }
    }

    #[test]
    fn cdcl_respects_conflict_limit_and_timeout() {
        // PHP(8, 7) requires many conflicts; a tiny conflict cap must return Unknown(ConflictLimit).
        let pigeons = 8usize;
        let holes = 7usize;
        let mut s = CdclSolver::new();
        let mut p = vec![vec![Lit::pos(0); holes]; pigeons];
        for row in &mut p {
            for cell in row.iter_mut() {
                *cell = s.new_var();
            }
        }
        for row in &p {
            s.add_clause(row);
        }
        for h in 0..holes {
            for (i, pi) in p.iter().enumerate() {
                for pj in &p[(i + 1)..] {
                    s.add_binary(!pi[h], !pj[h]);
                }
            }
        }
        let res = s.solve(SatLimits {
            max_conflicts: 5,
            deadline: None,
            max_learned_clauses: 1024,
        });
        assert_eq!(res, SatResult::Unknown(SatStopReason::ConflictLimit));
        assert_eq!(s.decision_level(), 0);

        // Already-expired deadline returns Unknown(Timeout) immediately.
        let mut s2 = CdclSolver::new();
        let _ = s2.new_var();
        let res2 = s2.solve(SatLimits {
            max_conflicts: 100_000,
            deadline: Some(Instant::now() - Duration::from_millis(1)),
            max_learned_clauses: 1024,
        });
        assert_eq!(res2, SatResult::Unknown(SatStopReason::Timeout));
        assert_eq!(s2.decision_level(), 0);
    }

    #[test]
    fn cdcl_backtracks_to_level_zero_for_incremental_resolve() {
        let mut s = CdclSolver::new();
        let a = s.new_var();
        let b = s.new_var();
        // (a | b) has 3 satisfying assignments.
        s.add_binary(a, b);

        let mut models = Vec::new();
        while let SatResult::Sat(m) = s.solve(SatLimits::default()) {
            assert_eq!(s.decision_level(), 0);
            let va = m[a.var() as usize];
            let vb = m[b.var() as usize];
            assert!(va || vb);
            models.push((va, vb));
            // Block this assignment and re-solve incrementally.
            s.add_binary(if va { !a } else { a }, if vb { !b } else { b });
        }
        assert_eq!(models.len(), 3);
    }
}
