mod a32;
mod a64;
mod x86;

use std::collections::{HashMap, VecDeque};

use crate::{BasicBlock, DecodedInsn, FlowKind, Isa};

const MAX_VISITS_PER_BLOCK: usize = 64;
pub(crate) const MAX_BOUNDED_ENTRIES: u64 = 4096;
pub(crate) const MAX_SCANNED_ENTRIES: u64 = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Root {
    Arg(u8),
    Fresh { va: u64, slot: u16 },
    Join { va: u64, reg: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Var {
    root: Root,
    bits: u8,
}

impl Var {
    const fn whole(root: Root) -> Var {
        Var { root, bits: 64 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Val {
    Lin { k: u64, var: Option<(Var, u64)> },
    Entry(Entry),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    k: u64,
    base: u64,
    var: Var,
    stride: u64,
    width: u8,
    signed: bool,
    shift: u8,
}

impl Val {
    const fn konst(k: u64) -> Val {
        Val::Lin { k, var: None }
    }

    fn as_const(self) -> Option<u64> {
        match self {
            Val::Lin { k, var: None } => Some(k),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cond {
    Hi,
    Hs,
    Lo,
    Ls,
}

impl Cond {
    fn negate(self) -> Cond {
        match self {
            Cond::Hi => Cond::Ls,
            Cond::Ls => Cond::Hi,
            Cond::Hs => Cond::Lo,
            Cond::Lo => Cond::Hs,
        }
    }

    fn mirror(self) -> Cond {
        match self {
            Cond::Hi => Cond::Lo,
            Cond::Lo => Cond::Hi,
            Cond::Hs => Cond::Ls,
            Cond::Ls => Cond::Hs,
        }
    }

    fn from_arm(cond: u32) -> Option<Cond> {
        match cond {
            0b0010 => Some(Cond::Hs),
            0b0011 => Some(Cond::Lo),
            0b1000 => Some(Cond::Hi),
            0b1001 => Some(Cond::Ls),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Bound {
    var: Var,
    k: u64,
    min: u64,
    max: u64,
    explicit: bool,
}

impl Bound {
    fn count(&self) -> Option<u64> {
        (self.max != u64::MAX && self.min <= self.max).then(|| self.max - self.min + 1)
    }

    fn bias(&self) -> u64 {
        self.k.wrapping_sub(self.min)
    }
}

pub(crate) type ReadFn<'a> = &'a dyn Fn(u64, u8) -> Option<u64>;
pub(crate) type CodeFn<'a> = &'a dyn Fn(u64) -> Option<&'a [u8]>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    regs: Vec<Val>,
    flags: Option<(Val, Val)>,
    bounds: Vec<Bound>,
    pushed: Option<u64>,
}

impl State {
    fn initial(nregs: usize) -> Self {
        State {
            regs: (0..nregs)
                .map(|r| Val::Lin {
                    k: 0,
                    var: Some((Var::whole(Root::Arg(r as u8)), 1)),
                })
                .collect(),
            flags: None,
            bounds: Vec::new(),
            pushed: None,
        }
    }

    fn bound_of(&self, var: Var, k: Option<u64>) -> Option<Bound> {
        let width = (var.bits < 64).then(|| Bound {
            var,
            k: 0,
            min: 0,
            max: (1u64 << var.bits) - 1,
            explicit: false,
        });
        let all: Vec<Bound> = self
            .bounds
            .iter()
            .copied()
            .chain(width)
            .filter(|b| b.var == var && k.is_none_or(|k| b.k == k))
            .collect();
        all.iter()
            .map(|b| {
                all.iter().filter(|c| c.k == b.k).fold(
                    Bound {
                        min: 0,
                        max: u64::MAX,
                        explicit: false,
                        ..*b
                    },
                    |acc, c| Bound {
                        min: acc.min.max(c.min),
                        max: acc.max.min(c.max),
                        explicit: acc.explicit || (c.explicit && c.max != u64::MAX),
                        ..acc
                    },
                )
            })
            .min_by_key(|b| (!b.explicit, b.max.saturating_sub(b.min), b.k))
    }

    fn range(&self, v: Val) -> Option<(u64, u64, bool)> {
        match v {
            Val::Lin { k, var: None } => Some((k, k, true)),
            Val::Lin {
                k,
                var: Some((var, 1)),
            } => self
                .bound_of(var, Some(k))
                .map(|b| (b.min, b.max, b.explicit)),
            _ => None,
        }
    }

    fn join(&self, other: &State, block: u64) -> State {
        let mut joined = Vec::new();
        let regs = self
            .regs
            .iter()
            .zip(&other.regs)
            .enumerate()
            .map(|(r, (&a, &b))| {
                if a == b {
                    return a;
                }
                let var = Var::whole(Root::Join {
                    va: block,
                    reg: r as u8,
                });
                if let (Some((xl, xh, ex)), Some((yl, yh, ey))) = (self.range(a), other.range(b)) {
                    joined.push(Bound {
                        var,
                        k: 0,
                        min: xl.min(yl),
                        max: xh.max(yh),
                        explicit: ex && ey,
                    });
                }
                Val::Lin {
                    k: 0,
                    var: Some((var, 1)),
                }
            })
            .collect();
        let mut bounds: Vec<Bound> = self
            .bounds
            .iter()
            .filter_map(|a| {
                other.bound_of(a.var, Some(a.k)).map(|b| Bound {
                    min: a.min.min(b.min),
                    max: a.max.max(b.max),
                    explicit: a.explicit && b.explicit,
                    ..*a
                })
            })
            .collect();
        bounds.retain(|b| !joined.iter().any(|j| j.var == b.var));
        bounds.extend(joined);
        bounds.sort_unstable();
        bounds.dedup();
        State {
            regs,
            flags: if self.flags == other.flags {
                self.flags
            } else {
                None
            },
            bounds,
            pushed: if self.pushed == other.pushed {
                self.pushed
            } else {
                None
            },
        }
    }
}

struct Machine<'r> {
    st: State,
    site: u64,
    slot: u16,
    read: ReadFn<'r>,
    mask: u64,
}

impl<'r> Machine<'r> {
    fn new(st: State, read: ReadFn<'r>, mask: u64) -> Self {
        Machine {
            st,
            site: 0,
            slot: 0,
            read,
            mask,
        }
    }

    fn at(&mut self, va: u64) {
        self.site = va;
        self.slot = 0;
    }

    fn fresh(&mut self) -> Val {
        let var = Var::whole(Root::Fresh {
            va: self.site,
            slot: self.slot,
        });
        self.slot = self.slot.wrapping_add(1);
        self.st.bounds.retain(|b| b.var.root != var.root);
        Val::Lin {
            k: 0,
            var: Some((var, 1)),
        }
    }

    fn add_bound(&mut self, bound: Bound) {
        if let Err(i) = self.st.bounds.binary_search(&bound) {
            self.st.bounds.insert(i, bound);
        }
    }

    fn fresh_bounded(&mut self, max: u64) -> Val {
        self.fresh_with(max, true)
    }

    fn fresh_width(&mut self, max: u64) -> Val {
        self.fresh_with(max, false)
    }

    fn fresh_with(&mut self, max: u64, explicit: bool) -> Val {
        let val = self.fresh();
        if let Val::Lin {
            var: Some((var, _)),
            ..
        } = val
        {
            self.add_bound(Bound {
                var,
                k: 0,
                min: 0,
                max,
                explicit,
            });
        }
        val
    }

    fn fresh_load(&mut self, width: u8, signed: bool) -> Val {
        match (width, signed) {
            (1, false) => self.fresh_width(0xFF),
            (2, false) => self.fresh_width(0xFFFF),
            _ => self.fresh(),
        }
    }

    fn reg(&self, r: usize) -> Val {
        self.st.regs[r]
    }

    fn set(&mut self, r: usize, v: Val) {
        self.st.regs[r] = v;
    }

    fn clobber(&mut self, r: usize) {
        let v = self.fresh();
        self.st.regs[r] = v;
    }

    fn clobber_set(&mut self, set: u32) {
        for r in 0..self.st.regs.len().min(32) {
            if set & (1 << r) != 0 {
                self.clobber(r);
            }
        }
    }

    fn add(&mut self, a: Val, b: Val) -> Val {
        match (a, b) {
            (Val::Lin { k: k1, var: v1 }, Val::Lin { k: k2, var: v2 }) => {
                let k = k1.wrapping_add(k2);
                match (v1, v2) {
                    (None, v) | (v, None) => Val::Lin { k, var: v },
                    (Some((x, s1)), Some((y, s2))) if x == y => Val::Lin {
                        k,
                        var: Some((x, s1.wrapping_add(s2))),
                    },
                    _ => self.fresh(),
                }
            }
            (Val::Entry(e), Val::Lin { k, var: None })
            | (Val::Lin { k, var: None }, Val::Entry(e)) => Val::Entry(Entry {
                k: e.k.wrapping_add(k),
                ..e
            }),
            _ => self.fresh(),
        }
    }

    fn sub_const(&mut self, a: Val, c: u64) -> Val {
        self.add(a, Val::konst(c.wrapping_neg()))
    }

    fn shl(&mut self, a: Val, n: u32) -> Val {
        if n >= 64 {
            return self.fresh();
        }
        match a {
            Val::Lin { k, var } => Val::Lin {
                k: k << n,
                var: var.map(|(v, s)| (v, s << n)),
            },
            Val::Entry(e) if e.k == 0 && u32::from(e.shift) + n < 64 => Val::Entry(Entry {
                shift: e.shift + n as u8,
                ..e
            }),
            Val::Entry(_) => self.fresh(),
        }
    }

    fn and_const(&mut self, a: Val, m: u64) -> Val {
        match a.as_const() {
            Some(c) => Val::konst(c & m),
            None if matches!(m, 0xFF | 0xFFFF | 0xFFFF_FFFF) => self.zext(a, m.count_ones()),
            None => self.fresh_bounded(m),
        }
    }

    fn zext(&mut self, a: Val, bits: u32) -> Val {
        if bits >= 64 {
            return a;
        }
        match a {
            Val::Lin { k, var: None } => Val::konst(k & ((1u64 << bits) - 1)),
            Val::Lin {
                k: 0,
                var: Some((_, 1)),
            } if bits >= 32 => a,
            Val::Lin {
                k: 0,
                var: Some((v, 1)),
            } => Val::Lin {
                k: 0,
                var: Some((
                    Var {
                        bits: v.bits.min(bits as u8),
                        ..v
                    },
                    1,
                )),
            },
            Val::Entry(e) if e.k == 0 && e.shift == 0 && u32::from(e.width) * 8 == bits => {
                Val::Entry(Entry { signed: false, ..e })
            }
            Val::Entry(e)
                if e.k == 0 && e.shift == 0 && u32::from(e.width) * 8 < bits && !e.signed =>
            {
                a
            }
            _ => {
                let f = self.fresh();
                self.zext(f, bits)
            }
        }
    }

    fn trunc32(&mut self, a: Val) -> Val {
        self.zext(a, 32)
    }

    fn extend(&mut self, a: Val, bits: u32, signed: bool) -> Val {
        if bits >= 64 {
            return a;
        }
        match a {
            Val::Lin { k, var: None } => {
                let v = k & ((1u64 << bits) - 1);
                Val::konst(if signed {
                    let shift = 64 - bits;
                    (((v << shift) as i64) >> shift) as u64
                } else {
                    v
                })
            }
            Val::Entry(e) if e.k == 0 && e.shift == 0 && u32::from(e.width) * 8 <= bits => {
                if u32::from(e.width) * 8 == bits {
                    Val::Entry(Entry { signed, ..e })
                } else if e.signed && !signed {
                    self.fresh()
                } else {
                    a
                }
            }
            Val::Lin {
                k: 0,
                var: Some((_, 1)),
            } if bits >= 32 && signed => a,
            _ if !signed => self.zext(a, bits),
            _ => self.fresh(),
        }
    }

    fn index(&mut self, a: Val) -> Val {
        let Val::Entry(e) = a else { return a };
        if let Some(b) = self.bound(e.var).filter(|b| b.explicit)
            && let Some(count) = b.count().filter(|&n| n <= MAX_BOUNDED_ENTRIES)
        {
            let mut hi = 0u64;
            let mut ok = true;
            for i in 0..count {
                let addr = e
                    .base
                    .wrapping_add(e.stride.wrapping_mul(i.wrapping_sub(b.bias())))
                    & self.mask;
                match (self.read)(addr, e.width) {
                    Some(raw) => {
                        let v = ext(raw, e.width, e.signed);
                        let v = e.k.wrapping_add(v << e.shift) & self.mask;
                        if e.signed && (v as i64) < 0 {
                            ok = false;
                            break;
                        }
                        hi = hi.max(v);
                    }
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                return self.fresh_bounded(hi);
            }
        }
        if e.k == 0 && e.shift == 0 {
            self.fresh_load(e.width, e.signed)
        } else {
            self.fresh()
        }
    }

    fn load(&mut self, addr: Val, width: u8, signed: bool) -> Val {
        match addr {
            Val::Lin { k, var: None } => match (self.read)(k & self.mask, width) {
                Some(raw) => Val::konst(ext(raw, width, signed) & self.mask),
                None => self.fresh_load(width, signed),
            },
            Val::Lin {
                k,
                var: Some((var, stride)),
            } if stride != 0 => {
                let bias = self.bound(var).map_or(0, |b| b.bias());
                let first = k.wrapping_add(stride.wrapping_mul(bias.wrapping_neg())) & self.mask;
                if (self.read)(first, width).is_some() {
                    Val::Entry(Entry {
                        k: 0,
                        base: k,
                        var,
                        stride,
                        width,
                        signed,
                        shift: 0,
                    })
                } else {
                    self.fresh_load(width, signed)
                }
            }
            _ => self.fresh_load(width, signed),
        }
    }

    fn cmp(&mut self, a: Val, b: Val) {
        self.st.flags = Some((a, b));
    }

    fn clear_flags(&mut self) {
        self.st.flags = None;
    }

    fn implied(&self, cond: Cond, holds: bool) -> Option<(Val, u64, u64)> {
        let (a, b) = self.st.flags?;
        let rel = if holds { cond } else { cond.negate() };
        let (x, c, rel) = match (a, b.as_const(), a.as_const()) {
            (_, Some(c), _) => (a, c, rel),
            (_, None, Some(c)) => (b, c, rel.mirror()),
            _ => return None,
        };
        let (min, max) = match rel {
            Cond::Ls => (0, c),
            Cond::Lo if c > 0 => (0, c - 1),
            Cond::Hs => (c, u64::MAX),
            Cond::Hi if c < u64::MAX => (c + 1, u64::MAX),
            _ => return None,
        };
        Some((x, min, max))
    }

    fn branch(&mut self, cond: Cond, holds: bool) {
        if let Some((
            Val::Lin {
                k,
                var: Some((var, 1)),
            },
            min,
            max,
        )) = self.implied(cond, holds)
        {
            self.add_bound(Bound {
                var,
                k,
                min,
                max,
                explicit: true,
            });
        }
    }

    fn select(&mut self, cond: Cond, a: Val, b: Val) -> Val {
        if a == b {
            return a;
        }
        let (holds, picked, other) = match (a.as_const(), b.as_const()) {
            (_, Some(c)) => (true, a, c),
            (Some(c), None) => (false, b, c),
            _ => return self.fresh(),
        };
        match self.implied(cond, holds) {
            Some((x, _, max))
                if x == picked && max != u64::MAX && matches!(x, Val::Lin { var: Some(_), .. }) =>
            {
                self.fresh_bounded(max.max(other))
            }
            _ => self.fresh(),
        }
    }

    fn bound(&self, var: Var) -> Option<Bound> {
        self.st.bound_of(var, None)
    }

    fn plan(&self, target: Val, interwork: bool) -> Option<Plan> {
        match target {
            Val::Entry(e) if e.stride != 0 && e.stride <= 8 => {
                let (bias, count, bounded) = match self.bound(e.var) {
                    Some(b) => match b.count() {
                        Some(n) if b.explicit && n <= MAX_BOUNDED_ENTRIES => (b.bias(), n, true),
                        n => (
                            b.bias(),
                            n.unwrap_or(u64::MAX).min(MAX_SCANNED_ENTRIES),
                            false,
                        ),
                    },
                    None => (0, MAX_SCANNED_ENTRIES, false),
                };
                Some(Plan {
                    kind: PlanKind::Table(e),
                    bias,
                    count,
                    bounded,
                    interwork,
                    mask: self.mask,
                })
            }
            Val::Lin {
                k,
                var: Some((var, scale)),
            } if (2..=8).contains(&scale) => {
                let b = self.bound(var).filter(|b| b.explicit)?;
                let count = b.count().filter(|&n| n <= MAX_BOUNDED_ENTRIES)?;
                Some(Plan {
                    kind: PlanKind::Computed { k, scale },
                    bias: b.bias(),
                    count,
                    bounded: true,
                    interwork,
                    mask: self.mask,
                })
            }
            _ => None,
        }
    }
}

fn ext(raw: u64, width: u8, signed: bool) -> u64 {
    let bits = u32::from(width) * 8;
    if bits >= 64 {
        return raw;
    }
    let v = raw & ((1u64 << bits) - 1);
    if signed {
        let shift = 64 - bits;
        (((v << shift) as i64) >> shift) as u64
    } else {
        v
    }
}

#[derive(Clone, Copy, Debug)]
enum PlanKind {
    Table(Entry),
    Computed { k: u64, scale: u64 },
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Plan {
    kind: PlanKind,
    bias: u64,
    pub(crate) count: u64,
    pub(crate) bounded: bool,
    pub(crate) interwork: bool,
    mask: u64,
}

impl Plan {
    pub(crate) fn slot(&self, i: u64) -> u64 {
        let v = i.wrapping_sub(self.bias);
        match self.kind {
            PlanKind::Table(e) => e.base.wrapping_add(e.stride.wrapping_mul(v)) & self.mask,
            PlanKind::Computed { k, scale } => k.wrapping_add(scale.wrapping_mul(v)) & self.mask,
        }
    }

    pub(crate) fn entry_size(&self) -> u8 {
        match self.kind {
            PlanKind::Table(e) => e.stride as u8,
            PlanKind::Computed { scale, .. } => scale as u8,
        }
    }

    pub(crate) fn is_data(&self) -> bool {
        matches!(self.kind, PlanKind::Table(_))
    }

    pub(crate) fn target(&self, i: u64, read: ReadFn<'_>) -> Option<u64> {
        match self.kind {
            PlanKind::Table(e) => {
                let raw = read(self.slot(i), e.width)?;
                let v = ext(raw, e.width, e.signed);
                Some(e.k.wrapping_add(v << e.shift) & self.mask)
            }
            PlanKind::Computed { .. } => Some(self.slot(i)),
        }
    }
}

trait Lifter {
    fn nregs(&self) -> usize;

    fn step(&mut self, m: &mut Machine<'_>, insn: &DecodedInsn, edge: Option<bool>);

    fn jump(&mut self, m: &mut Machine<'_>, insn: &DecodedInsn) -> Option<Plan>;
}

fn lifter(isa: Isa, code: CodeFn<'_>) -> Box<dyn Lifter + '_> {
    match isa {
        Isa::X86_64 | Isa::X86 => Box::new(x86::Lifter::new(isa, code)),
        Isa::Aarch64 => Box::new(a64::Lifter),
        Isa::Arm32 | Isa::Thumb => Box::new(a32::Lifter::new(isa)),
    }
}

pub(crate) fn evaluate(
    isa: Isa,
    blocks: &[BasicBlock],
    entry: u64,
    jumps: &[u64],
    read: ReadFn<'_>,
    code: CodeFn<'_>,
) -> Vec<(u64, Plan)> {
    let mut lifter = lifter(isa, code);
    let mask = isa.address_mask();
    let index: HashMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start_va, i))
        .collect();
    let Some(&start) = index.get(&entry) else {
        return Vec::new();
    };
    let mut ins: Vec<Option<State>> = vec![None; blocks.len()];
    ins[start] = Some(State::initial(lifter.nregs()));
    let mut queue = VecDeque::from([start]);
    let mut queued = vec![false; blocks.len()];
    queued[start] = true;
    let mut budget = blocks.len().saturating_mul(MAX_VISITS_PER_BLOCK);
    while let Some(b) = queue.pop_front() {
        queued[b] = false;
        if budget == 0 {
            break;
        }
        budget -= 1;
        let Some(state) = ins[b].clone() else {
            continue;
        };
        let block = &blocks[b];
        let Some((last, body)) = block.insns.split_last() else {
            continue;
        };
        let mut m = Machine::new(state, read, mask);
        for insn in body {
            m.at(insn.va);
            lifter.step(&mut m, insn, None);
        }
        let target = match last.flow {
            FlowKind::CondBranch(Some(t)) if t != last.end_va() => Some(t),
            _ => None,
        };
        for &succ in &block.succs {
            let Some(&j) = index.get(&succ) else { continue };
            let mut out = Machine::new(m.st.clone(), read, mask);
            out.at(last.va);
            lifter.step(&mut out, last, target.map(|t| t == succ));
            let merged = match &ins[j] {
                None => out.st,
                Some(cur) => cur.join(&out.st, succ),
            };
            if ins[j].as_ref() != Some(&merged) {
                ins[j] = Some(merged);
                if !queued[j] {
                    queued[j] = true;
                    queue.push_back(j);
                }
            }
        }
    }
    let mut plans = Vec::new();
    for &jump in jumps {
        let Some((b, block)) = blocks
            .iter()
            .enumerate()
            .find(|(_, bb)| bb.insns.last().is_some_and(|i| i.va == jump))
        else {
            continue;
        };
        let Some(state) = ins[b].clone() else {
            continue;
        };
        let Some((last, body)) = block.insns.split_last() else {
            continue;
        };
        let mut m = Machine::new(state, read, mask);
        for insn in body {
            m.at(insn.va);
            lifter.step(&mut m, insn, None);
        }
        m.at(last.va);
        if let Some(plan) = lifter.jump(&mut m, last) {
            plans.push((jump, plan));
        }
    }
    plans
}

fn step_maybe_conditional(
    m: &mut Machine<'_>,
    insn: &DecodedInsn,
    step: impl FnOnce(&mut Machine<'_>),
) {
    if !insn.conditional {
        step(m);
        return;
    }
    let before = m.st.regs.clone();
    let flags = m.st.flags;
    step(m);
    for (r, old) in before.iter().enumerate() {
        if m.st.regs[r] != *old {
            m.clobber(r);
        }
    }
    if m.st.flags != flags {
        m.clear_flags();
    }
}
