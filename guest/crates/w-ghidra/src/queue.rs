//! Background work ordering for T3 (§8.2 routing rule 3).
//!
//! `lysed` sends `DecompileT3` requests for application functions already
//! ordered by call-graph centrality, and may pipeline the whole list. The
//! adapter keeps that order exactly: one response per request, in request
//! order. Repeated requests for the same function are served from a small
//! bounded cache so a re-queued hot function costs no second decompile.

use std::collections::{HashMap, VecDeque};

use lyse_proto::wire::WorkerResponse;

/// FIFO of pending work. `T` is a decoded request or a decode failure.
#[derive(Debug)]
pub struct WorkQueue<T> {
    items: VecDeque<T>,
}

impl<T> Default for WorkQueue<T> {
    fn default() -> Self {
        Self {
            items: VecDeque::new(),
        }
    }
}

impl<T> WorkQueue<T> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append in arrival order, which is `lysed`'s priority order.
    pub fn push(&mut self, item: T) {
        self.items.push_back(item);
    }

    /// Append a batch that is already ordered by priority.
    pub fn extend_prioritized<I: IntoIterator<Item = T>>(&mut self, batch: I) {
        self.items.extend(batch);
    }

    pub fn pop(&mut self) -> Option<T> {
        self.items.pop_front()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// Order a function list by descending centrality score. Ties keep their
/// input order, so equal-score functions stay in `lysed`'s order.
pub fn order_by_centrality(mut fns: Vec<(u64, u32)>) -> Vec<u64> {
    fns.sort_by_key(|f| std::cmp::Reverse(f.1));
    let mut seen = std::collections::HashSet::new();
    fns.into_iter()
        .filter_map(|(va, _)| seen.insert(va).then_some(va))
        .collect()
}

/// Bounded FIFO-evicting cache of finished results keyed by
/// `(slice_sha256, entry_va)`.
#[derive(Debug)]
pub struct ResultCache {
    cap: usize,
    order: VecDeque<([u8; 32], u64)>,
    map: HashMap<([u8; 32], u64), WorkerResponse>,
}

impl ResultCache {
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            order: VecDeque::new(),
            map: HashMap::new(),
        }
    }

    pub fn get(&self, slice: &[u8; 32], va: u64) -> Option<&WorkerResponse> {
        self.map.get(&(*slice, va))
    }

    pub fn insert(&mut self, slice: [u8; 32], va: u64, resp: WorkerResponse) {
        if self.cap == 0 {
            return;
        }
        let key = (slice, va);
        if self.map.insert(key, resp).is_none() {
            self.order.push_back(key);
        }
        while self.map.len() > self.cap {
            match self.order.pop_front() {
                Some(old) => {
                    self.map.remove(&old);
                }
                None => break,
            }
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}
