use std::collections::{HashMap, VecDeque};

use lyse_proto::wire::WorkerResponse;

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

    pub fn push(&mut self, item: T) {
        self.items.push_back(item);
    }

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

pub fn order_by_centrality(mut fns: Vec<(u64, u32)>) -> Vec<u64> {
    fns.sort_by_key(|f| std::cmp::Reverse(f.1));
    let mut seen = std::collections::HashSet::new();
    fns.into_iter()
        .filter_map(|(va, _)| seen.insert(va).then_some(va))
        .collect()
}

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
