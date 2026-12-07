//! Content-addressed corpus and crash-input minimization.
//!
//! Inputs are identified only by [`InputId`] (SHA-256 plus length). The bytes
//! live in memory and, optionally, in a [`DiskStore`] directory where each file
//! is named by its lowercase hex digest. lyse reads those files only through
//! an explicit, framed dereference; the wire never carries them.

use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use lyse_proto::hash::hex_encode;
use lyse_proto::id::Sha256;

use crate::wire::InputId;

/// Default caps for the in-memory queue.
pub const DEFAULT_MAX_ENTRIES: usize = 4096;
pub const DEFAULT_MAX_BYTES: usize = 64 << 20;

/// In-memory, deduplicated corpus.
#[derive(Debug, Clone)]
pub struct Corpus {
    entries: Vec<Vec<u8>>,
    ids: HashSet<Sha256>,
    bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl Default for Corpus {
    fn default() -> Self {
        Self::with_caps(DEFAULT_MAX_ENTRIES, DEFAULT_MAX_BYTES)
    }
}

impl Corpus {
    pub fn with_caps(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: Vec::new(),
            ids: HashSet::new(),
            bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    /// Add an input. Returns its id when it was new and fit the caps.
    pub fn add(&mut self, input: &[u8]) -> Option<InputId> {
        let id = InputId::of(input);
        if self.ids.contains(&id.sha256)
            || self.entries.len() >= self.max_entries
            || self.bytes.saturating_add(input.len()) > self.max_bytes
        {
            return None;
        }
        self.ids.insert(id.sha256);
        self.bytes += input.len();
        self.entries.push(input.to_vec());
        Some(id)
    }

    pub fn contains(&self, id: &InputId) -> bool {
        self.ids.contains(&id.sha256)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, idx: usize) -> Option<&[u8]> {
        self.entries.get(idx).map(Vec::as_slice)
    }
}

/// Directory of inputs named by the hex SHA-256 of their bytes.
#[derive(Debug, Clone)]
pub struct DiskStore {
    dir: PathBuf,
}

impl DiskStore {
    /// Use `dir`, creating it with mode `0700` if it does not exist.
    pub fn open(dir: &Path) -> io::Result<Self> {
        if !dir.exists() {
            fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }
        }
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    pub fn path_of(&self, id: &InputId) -> PathBuf {
        self.dir.join(hex_encode(&id.sha256.0))
    }

    /// Store `bytes` under their content address. Idempotent.
    pub fn put(&self, bytes: &[u8]) -> io::Result<InputId> {
        let id = InputId::of(bytes);
        let path = self.path_of(&id);
        if path.exists() {
            return Ok(id);
        }
        let tmp = self.dir.join(format!(".tmp-{}", hex_encode(&id.sha256.0)));
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        Ok(id)
    }

    /// Load the input named by `id`. Missing, oversized, or corrupt files
    /// (content that does not hash to `id`) return `None`.
    pub fn get(&self, id: &InputId, max_len: u32) -> Option<Vec<u8>> {
        if id.len > max_len {
            return None;
        }
        let bytes = fs::read(self.path_of(id)).ok()?;
        (InputId::of(&bytes) == *id).then_some(bytes)
    }
}

/// Delta-debugging (ddmin) minimizer. `still_fails` must return true when an
/// input keeps the crash signature of the original. Runs at most `max_tests`
/// oracle calls. The result always satisfies `still_fails` unless the
/// original itself does not, in which case the original is returned.
pub fn minimize(
    input: &[u8],
    max_tests: usize,
    mut still_fails: impl FnMut(&[u8]) -> bool,
) -> (Vec<u8>, usize) {
    let mut tests = 0usize;
    let mut cur = input.to_vec();
    if cur.len() <= 1 {
        return (cur, tests);
    }
    let mut n = 2usize;
    'outer: while cur.len() >= 2 && tests < max_tests {
        let chunk = cur.len().div_ceil(n);
        // Try removing each chunk (testing the complement).
        let mut start = 0;
        while start < cur.len() {
            if tests >= max_tests {
                break 'outer;
            }
            let end = (start + chunk).min(cur.len());
            let mut cand = Vec::with_capacity(cur.len() - (end - start));
            cand.extend_from_slice(&cur[..start]);
            cand.extend_from_slice(&cur[end..]);
            tests += 1;
            if !cand.is_empty() && still_fails(&cand) {
                cur = cand;
                n = (n - 1).max(2);
                continue 'outer;
            }
            start = end;
        }
        if n >= cur.len() {
            break;
        }
        n = (n * 2).min(cur.len());
    }
    // Then try zeroing bytes, which keeps lengths stable for length-checked
    // parsers and makes the minimized input more canonical.
    for i in 0..cur.len() {
        if tests >= max_tests {
            break;
        }
        if cur[i] == 0 {
            continue;
        }
        let mut cand = cur.clone();
        cand[i] = 0;
        tests += 1;
        if still_fails(&cand) {
            cur = cand;
        }
    }
    (cur, tests)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corpus_dedups_and_caps() {
        let mut c = Corpus::with_caps(2, 10);
        assert!(c.add(b"abc").is_some());
        assert!(c.add(b"abc").is_none());
        assert!(c.add(b"0123456789").is_none(), "byte cap");
        assert!(c.add(b"de").is_some());
        assert!(c.add(b"f").is_none(), "entry cap");
        assert_eq!(c.len(), 2);
        assert!(c.contains(&InputId::of(b"de")));
        assert_eq!(c.get(1), Some(&b"de"[..]));
    }

    #[test]
    fn disk_store_is_content_addressed_and_verified() {
        let dir = std::env::temp_dir().join(format!("lyse-libafl-store-{}", std::process::id()));
        let store = DiskStore::open(&dir).unwrap();
        let id = store.put(b"payload").unwrap();
        assert_eq!(id, InputId::of(b"payload"));
        assert_eq!(
            store.path_of(&id).file_name().unwrap().to_str().unwrap(),
            hex_encode(&id.sha256.0)
        );
        assert_eq!(store.get(&id, 1024).as_deref(), Some(&b"payload"[..]));
        assert_eq!(store.get(&id, 3), None, "over the length cap");
        fs::write(store.path_of(&id), b"tampered").unwrap();
        assert_eq!(store.get(&id, 1024), None, "hash mismatch");
        assert_eq!(store.get(&InputId::of(b"missing"), 1024), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ddmin_finds_the_needle() {
        // Crashes iff the input contains both b'X' and b'Y' in order.
        let input = b"aaaaXbbbbbbbbbbbbbbYcccc";
        let oracle = |i: &[u8]| {
            let x = i.iter().position(|&b| b == b'X');
            let y = i.iter().position(|&b| b == b'Y');
            matches!((x, y), (Some(x), Some(y)) if x < y)
        };
        let (min, tests) = minimize(input, 10_000, oracle);
        assert_eq!(min, b"XY");
        assert!(tests > 0);
    }

    #[test]
    fn ddmin_respects_budget_and_keeps_signature() {
        let input = vec![1u8; 512];
        let (min, tests) = minimize(&input, 5, |i| i.len() >= 100);
        assert!(tests <= 5);
        assert!(min.len() >= 100);
        let (same, _) = minimize(b"zz", 100, |_| false);
        assert_eq!(same, b"zz");
    }
}
